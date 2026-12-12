"""Copying one scanned host onto another, in any direction (docs/host-migration.md): the plans, and what is at risk.

build() turns "copy SOURCE to TARGET, with these choices" into ordinary plans, so nothing here runs anything:

  1. a change plan on the target: a snapshot before, the source's packages, its accounts, its data filesystems made
     on the target's disks and mounted where they were, and its share files. Formatting is the existing `format` step,
     with its three locks; the rest are the existing `mount`, `subvolume` and snapshot steps, and the steps of
     steps_clone.py.
  2. a Moves plan for user files: none, structure (folders with owners and modes, nothing in them), chosen folders, or
     everything. It copies and never deletes, and a file it would overwrite is kept beside it (keep_replaced).
  3. a change plan with the snapshot after, to run last.

Each is checked and run as any plan is. risks() lists every way the plans could lose or hide data, with what the index
knows of it, for the check to show and the operator to accept before running anything.
"""
from __future__ import annotations

import copy
import datetime as dt
import json
import re
import shlex

from . import changes, hostconfig, pkglist, steps_clone, steps_services
from .changes import OS_MOUNTS
from .db import Conn, epoch
from .moves import host_slug

LEVELS = ('none', 'structure', 'all')
# on a test copy the target's own logins stay: the source's would lock out whoever set the copy up, and StorageForge
KEEP_LOGINS = ['/*/.ssh/authorized_keys', '/*/.ssh/authorized_keys2']
MODES = ('test', 'migrate')
# folders a desktop fills with what it can make again
CACHES = ['.cache/', '.var/app/*/cache/', '.local/share/Steam/', '.local/share/Trash/', '.mozilla/firefox/*/cache2/', '.thumbnails/']


def _label(text: str, fstype: str) -> str:
    raw = re.sub(r'[^A-Za-z0-9_-]', '', text.strip('/').replace('/', '-')) or 'data'
    return raw[:changes.LABEL_MAX.get(fstype, 16)]


def _host(conn: Conn, name: str) -> dict:
    hs = changes.hosts(conn)
    h = changes.find_host(hs, name)
    if not h:
        raise LookupError(f'{name} has not been scanned')
    return h


def _libvirt_home(conn: Conn, target: str) -> str | None:
    """The scanned libvirt host that runs a VM of this name, if any."""
    from . import inframeasure
    for (host,) in conn.all('SELECT hostname FROM hosts'):
        r = inframeasure.reading(conn, host) or {}
        if any((d.get('name') or '').lower() in (target.lower(), host_slug(target)) for d in r.get('libvirt') or []):
            return host
    return None


def _root(h: dict) -> dict | None:
    return next((m for m in h['mounts'] if m['target'] == '/'), None)


# options the kernel reports from the geometry of one disk (ext4 stripe, XFS sunit and swidth): wrong on another
GEOMETRY = ('stripe=', 'sunit=', 'swidth=')
WHOLE_MEMBER_FS = ('linux_raid_member', 'LVM2_member')
DISK_WRITES = ('md-array', 'partition', 'partition-add', 'format', 'zfs-pool', 'lvm-vg', 'lvm-vg-extend', 'btrfs-add')
# where the plans write on the target, besides /: each is snapshotted too when it is its own subvolume or volume
WRITTEN = ('/home', '/var', '/srv', '/opt', '/root', '/usr/local')


def tools_for(tasks: list[dict], pm: str | None) -> list[str]:
    """The packages that hold the commands of these steps, by the names of this package manager."""
    fs = {t['params'].get('fstype') for t in tasks} | {'btrfs' for t in tasks if t['type'].startswith('btrfs') or t['type'] in ('subvolume', 'snapshot')}
    out = []
    if any(t['type'] in ('partition', 'partition-add') for t in tasks):
        out.append('parted')
    if any(t['type'] == 'md-array' for t in tasks):
        out.append('mdadm')
    if any(t['type'].startswith('lvm-') for t in tasks):
        out.append('lvm2')
    names = {'btrfs': 'btrfsprogs' if pm in ('zypper', 'transactional') else 'btrfs-progs', 'xfs': 'xfsprogs',
             'vfat': 'dosfstools', 'exfat': 'exfatprogs', 'ext4': 'e2fsprogs'}
    out += [names[f] for f in sorted(fs - {None, ''}) if f in names]
    if any(t['type'].startswith('zfs-') for t in tasks) and pm == 'apt-get':
        out.append('zfsutils-linux')         # elsewhere ZFS comes from a repository of its own, which is never added
    return out


def _snapshot_tasks(conn: Conn, h: dict, when: str, stamp: str, notes: list, risks: list) -> list[dict]:
    """A snapshot of what the plans write to on the target: its VM disks if it is a VM we can see, else its root."""
    name = f'sf-clone-{when}-{stamp}'
    kvm = _libvirt_home(conn, h['name'])
    if kvm:
        return [{'type': 'workload-action', 'host': kvm, 'params': {'runtime': 'libvirt', 'name': h['name'], 'action': 'snapshot'},
                 'note': f'{when} the copy: every disk of the VM'}]
    root = _root(h) or {}
    fs, src = root.get('fstype') or '', root.get('source') or ''
    # what else the plans write to on a system that splits it off: accounts and files go to /home, packages to /var
    others = sorted((m for m in h['mounts'] if m['target'] in WRITTEN and m['state'] != 'gone'), key=lambda m: m['target'])
    if fs == 'btrfs':
        dev = src.split('[')[0]
        subs = [m for m in others if m.get('fstype') == 'btrfs' and (m.get('source') or '').split('[')[0] == dev]
        return [{'type': 'snapshot', 'host': h['name'], 'params': {'source': m['target'], 'readonly': True,
                 'dest': f'/.snapshots/{name}' + ('' if m['target'] == '/' else '-' + m['target'].strip('/').replace('/', '-'))},
                 'note': f'{when} the copy'} for m in [root, *subs]]
    if fs == 'zfs' and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,199}', src):
        return [{'type': 'zfs-snapshot', 'host': h['name'], 'params': {'dataset': src, 'name': name, 'recursive': True}, 'note': f'{when} the copy'}]
    lvs = []
    for mt in [root, *others]:
        m = re.fullmatch(r'/dev/mapper/([A-Za-z0-9+_.]+?)-([A-Za-z0-9+_.]+)', mt.get('source') or '')
        if m and '--' not in m[0] and (m[1], m[2]) not in [x[:2] for x in lvs]:
            lvs.append((m[1], m[2], mt['target']))
    if lvs and lvs[0][2] == '/':
        return [{'type': 'lvm-snapshot', 'host': h['name'], 'params': {'vg': vg, 'lv': lv, 'name': name, 'size': '5G'}, 'note': f'{when} the copy: {at}'}
                for vg, lv, at in lvs]
    if when == 'before':
        risks.append({'level': 'crit', 'id': 'no-snapshot', 'text': f'{h["name"]}\'s root is {fs or "an unknown filesystem"} on {src or "an unknown device"}, which can\'t be snapshotted: '
                      'nothing the plans change on it can be undone. Back it up first, or copy to a VM instead'})
    return []


def _part_name(disk: str, num) -> str:
    return f'{disk}{"p" if disk[-1:].isdigit() else ""}{num}'


def _live_on(bp: dict, h: dict) -> dict:
    """Mount point -> the disk its live mount comes from, when the source is a disk or a partition of one."""
    on = {p['id']: _bare(d['dev']) for d in bp['devices'] for p in d['partitions']} | {_bare(d['dev']): _bare(d['dev']) for d in bp['devices']}
    return {m['target']: on[_bare(m.get('source'))] for m in h['mounts'] if _bare(m.get('source')) in on}


def _os_disks(bp: dict, h: dict) -> set:
    """Disks holding the running system: a partition or subvolume at /, /boot and the like, a member of a pool that is,
    or the disk a live system mount comes from (a whole-disk root has no partition to say so)."""
    on = {p['id']: _bare(d['dev']) for d in bp['devices'] for p in d['partitions']}
    os_ = {_bare(d['dev']) for d in bp['devices'] for p in d['partitions']
           if p.get('mount') in OS_MOUNTS or any(sv.get('mount') in OS_MOUNTS for sv in p.get('subvolumes') or [])}
    os_ |= {d for m, d in _live_on(bp, h).items() if m in OS_MOUNTS}
    for pool in bp['pools']:
        if pool.get('mount') in OS_MOUNTS or any(ds.get('mount') in OS_MOUNTS for ds in pool.get('datasets') or []):
            os_ |= {on.get(_bare(m), _bare(m)) for m in pool.get('members') or []}
    return os_


def _bare(dev) -> str:
    return str(dev or '').removeprefix('/dev/')


def _storage(conn: Conn, src: dict, tgt: dict, mapping: dict | str, notes: list, risks: list, not_carried: list, carried: set) -> list[dict]:
    """The source's data disks, laid out again on the target's: partitions, filesystems, btrfs, ZFS and LVM pools, and
    their mounts. The source's layout, moved onto the target's disks, is handed to fromdesign as a design for the
    target, so the steps are the ones the planner stages, in its order."""
    from . import blueprint, fromdesign
    sbp, tbp = blueprint.from_index(conn, src['name']), blueprint.from_index(conn, tgt['name'])
    s_os, t_os = _os_disks(sbp, src), _os_disks(tbp, tgt)
    s_live = _live_on(sbp, src)
    s_disks = {_bare(d['dev']): d for d in sbp['devices']}
    t_disks = {_bare(d['dev']): d for d in tbp['devices']}
    on = {p['id']: _bare(d['dev']) for d in sbp['devices'] for p in d['partitions']}
    data = [n for n, d in sorted(s_disks.items()) if n not in s_os and (d['partitions'] or d.get('member'))
            and not all(p.get('fs') == 'iso9660' for p in d['partitions'])]
    for pool in sbp['pools']:
        disks = {on.get(_bare(m), _bare(m)) for m in pool.get('members') or []}
        if disks & s_os and pool.get('mount') not in OS_MOUNTS:
            not_carried.append(f'{pool.get("name")} ({pool.get("type")}): it shares the system disk, which the copy leaves to the base install. Stage it by hand')
    if mapping == 'auto':
        free = [n for n, d in sorted(t_disks.items()) if n not in t_os and (d.get('serial') or '').startswith('sf-data')
                and not d['partitions'] and not d.get('member')]
        mapping = {f'/dev/{a}': f'/dev/{b}' for a, b in zip(data, free)}
    dmap = {}
    for key, dev in mapping.items():
        dev = _bare(dev)
        if key.startswith('/dev/'):
            sd = _bare(key)
        else:      # a mount point: the disk under it, when it is one disk
            under = {_bare(d['dev']) for d in sbp['devices'] for p in d['partitions'] if p.get('mount') == key
                     or any(sv.get('mount') == key for sv in p.get('subvolumes') or [])}
            under |= {on.get(_bare(m), _bare(m)) for pool in sbp['pools'] if key in {pool.get('mount')} | {ds.get('mount') for ds in pool.get('datasets') or []}
                      for m in pool.get('members') or []}
            if len(under) != 1:
                raise ValueError(f'{key} is on {len(under) or "no"} disk(s) of {src["name"]}: map its disks instead, as /dev/sdb=/dev/vdb')
            sd = under.pop()
        if sd not in s_disks:
            raise ValueError(f'{src["name"]} has no disk {sd}')
        if dev not in t_disks:
            raise ValueError(f'{tgt["name"]} has no disk {dev}')
        if dev in t_os:
            raise ValueError(f'/dev/{dev} holds the running system of {tgt["name"]}: the copy never writes to it')
        if dev in dmap.values():
            raise ValueError(f'/dev/{dev} is given for two disks')
        dmap[sd] = dev
    def mounts_on(sd):
        d = s_disks[sd]
        ids = {p['id'] for p in d['partitions']} | {sd}
        got = {p.get('mount') for p in d['partitions']} | {sv.get('mount') for p in d['partitions'] for sv in p.get('subvolumes') or []}
        for pool in sbp['pools']:
            if ids & {_bare(m) for m in pool.get('members') or []}:
                got |= {pool.get('mount')} | {ds.get('mount') for ds in pool.get('datasets') or []}
        got |= {m for m, d in s_live.items() if d == sd}
        return sorted(got - {None, ''})

    for sd in data:
        if sd not in dmap:
            what = ', '.join(mounts_on(sd)) or s_disks[sd].get('member') or 'its filesystems'
            not_carried.append(f'/dev/{sd} ({what}): no target disk given (--map /dev/{sd}=/dev/…)')

    design = copy.deepcopy(tbp)
    design['metadata'] = {**design.get('metadata', {}), 'host': tgt['name'], 'identifiers': 'LABEL'}
    rename = {}
    for sd, td in list(dmap.items()):
        d = s_disks[sd]
        parts = d['partitions']
        if any(p.get('encrypted') for p in parts):
            not_carried.append(f'/dev/{sd}: it is encrypted (LUKS), and its key is yours to keep. Set it up by hand')
            dmap.pop(sd)
            continue
        if not d.get('member') and all((p.get('fs') or 'none') == 'none' and not p.get('member') for p in parts):
            on_it = ', '.join(mounts_on(sd))
            not_carried.append(f'/dev/{sd}{f" ({on_it})" if on_it else ""}: the scan read no filesystem on it (lsblk gave none), so there is no layout to copy. Stage it by hand')
            dmap.pop(sd)
            continue
        whole_zfs = (parts and parts[0].get('fs') == 'zfs_member'
                     and all(p is parts[0] or ((p.get('fs') or 'none') == 'none' and (p.get('sizeBytes') or 0) <= 64 << 20) for p in parts))
        dev = {'dev': f'/dev/{td}', 'table': d.get('table') or 'gpt', 'member': d.get('member'), 'partitions': []}
        whole_member = len(parts) == 1 and parts[0]['id'] == sd and parts[0].get('member') and parts[0].get('fs') in WHOLE_MEMBER_FS
        if whole_member:      # the whole disk is in an md array or an LVM volume group: no partition table to make
            dev['member'] = parts[0]['member']
            rename[parts[0]['id']] = td
        elif whole_zfs:
            dev['member'] = parts[0].get('member')
            rename[parts[0]['id']] = td
        else:
            for i, p in enumerate(parts):
                pid = td if p['id'] == sd else _part_name(td, p.get('num') or i + 1)
                rename[p['id']] = pid
                q = {**p, 'id': pid, 'uuid': None}
                if p.get('fs') in changes.MKFS and not p.get('label') and p.get('mount'):
                    q['label'] = _label(p['mount'], p['fs'])
                if p.get('mount') or p.get('subvolumes'):
                    q['options'] = list(dict.fromkeys([*(o for o in p.get('options') or [] if not o.startswith(GEOMETRY)), 'nofail']))
                if i == len(parts) - 1:
                    q['sizeBytes'], q['rest'] = None, True        # the last one takes the rest of the target disk
                dev['partitions'].append(q)
        rename[sd] = td
        design['devices'] = [x for x in design['devices'] if _bare(x['dev']) != td] + [dev]
        have_b, was_b = t_disks[td].get('sizeBytes') or 0, d.get('sizeBytes') or 0
        if not whole_zfs and have_b < sum(p.get('sizeBytes') or 0 for p in parts[:-1]) + (64 << 20):
            risks.append({'level': 'crit', 'id': f'small-{td}', 'text': f'/dev/{td} is smaller than the partitions of /dev/{sd} before its last one'})
        elif have_b < was_b - (64 << 20):
            risks.append({'level': 'warn', 'id': f'small-{td}', 'text': f'/dev/{td} ({have_b / 2**30:.1f} GiB) is smaller than /dev/{sd} '
                          f'({was_b / 2**30:.1f} GiB): what {src["name"]} keeps there has to fit'})
    # the target's pools on disks it gives up go; the source's pools come, on their new members
    t_on = {p['id']: _bare(d['dev']) for d in tbp['devices'] for p in d['partitions']}
    design['pools'] = [p for p in design['pools'] if not {t_on.get(_bare(m), _bare(m)) for m in p.get('members') or []} & set(dmap.values())]
    pooled = set()
    for pool in sbp['pools']:
        members = [_bare(m) for m in pool.get('members') or []]
        if not members or not all(m in rename for m in members):
            continue
        pooled |= set(members)
        q = {**copy.deepcopy(pool), 'members': [rename[m] for m in members], 'uuid': None}
        if q.get('type') == 'mdadm' and q.get('fs') in changes.MKFS and not q.get('label') and q.get('mount'):
            q['label'] = _label(q['mount'], q['fs'])      # mounted by label: the array's device name is not kept
        if q.get('mount') or q.get('datasets'):
            q['options'] = list(dict.fromkeys([*(q.get('options') or []), 'nofail']))
        design['pools'].append(q)
    # a btrfs that is in no pool is planned as a pool of one, so its subvolumes are made and mounted in the same plan
    for dev in design['devices']:
        for p in dev['partitions']:
            if p['id'] in rename.values() and p.get('fs') == 'btrfs' and p['id'] not in {rename.get(m) for m in pooled}:
                label = p.get('label') or _label(p.get('mount') or (p.get('subvolumes') or [{}])[0].get('mount') or p['id'], 'btrfs')
                p['label'] = label
                design['pools'].append({'name': label, 'type': 'btrfs', 'level': 'single', 'metaLevel': 'dup', 'members': [p['id']],
                                        'label': label, 'mount': p.get('mount') if not p.get('subvolumes') else None, 'options': p.get('options')})
    if dmap:
        # the plan is checked against the target's last scan: a copy planned onto it since may have filled the disks
        # epoch seconds, as change_plans.created_at is: PostgreSQL gives the scan time as a timestamp and refused the comparison
        seen = epoch(conn.scalar('SELECT last_scanned_at FROM hosts WHERE lower(hostname) = lower(:n)', {'n': tgt['name']})) or 0
        for (body,) in conn.all('SELECT body_json FROM change_plans WHERE created_at > :t', {'t': seen}):
            b = body if isinstance(body, dict) else json.loads(body or '{}')
            if any(t.get('host') == tgt['name'] and t.get('type') in DISK_WRITES for t in b.get('tasks') or []):
                risks.append({'level': 'crit', 'id': 'scan-older-than-plan', 'text': f'{tgt["name"]} was last scanned before "{b.get("name")}", '
                              'which writes to its disks: scan it again first, or this plan takes disks that may no longer be empty'})
                break
    out = fromdesign.plan(conn, design, blank=set(dmap.values()))
    for m in out['manual']:
        not_carried.append(f'{m["what"]}: {m["why"]}')
    held = {td for td in dmap.values() if t_disks[td]['partitions'] or t_disks[td].get('member')}
    for td in sorted(set(dmap.values())):
        sd = next(k for k, v in dmap.items() if v == td)
        what = ', '.join(sorted({f'{p["fs"]} of {p["member"]}' if p.get('member') else p['fs'] for p in t_disks[td]['partitions']
                                 if (p.get('fs') or 'none') != 'none'})) or t_disks[td].get('member') or 'partitions'
        risks.append({'level': 'crit' if td in held else 'warn', 'id': f'format-/dev/{td}', 'destroys': True,
                      'text': f'/dev/{td} on {tgt["name"]} takes the layout of /dev/{sd}'
                      + (f': what it holds now ({what}) is destroyed' if td in held else ' (the last scan saw nothing on it)')
                      + '. The script does it only with --apply --destructive, and the device typed again'})
    tasks = []
    tops = {t['params']['target'] for t in out['tasks'] if t['type'] == 'unmount'}
    for top in sorted(tops):
        notes.append(f'the top level of a btrfs is left mounted at {top}, where its subvolumes are made: unmounting it in the same plan would be undone by every rerun')
    for t in out['tasks']:
        if t['type'] == 'unmount' and t['params']['target'] in tops:
            continue
        spec = changes.TYPES[t['type']]
        if any(f['name'] == 'confirm' for f in spec['fields']):
            t['params']['confirm'] = t['params'].get('device') or t['params'].get('disk') or t['params'].get('devices') or ''
        tasks.append({'type': t['type'], 'host': tgt['name'], 'params': t['params'], 'note': f'the layout of {src["name"]}'})
    made = {t['params'].get('target') for t in tasks if t['type'] == 'mount'} | {t['params'].get('mountpoint') for t in tasks if t['type'] in ('zfs-pool', 'zfs-dataset')}
    for pool in design['pools']:      # a ZFS dataset with no mountpoint of its own mounts under its pool
        if pool.get('type') == 'zfs' and pool.get('mount') in made:
            made |= {ds.get('mount') for ds in pool.get('datasets') or []}
    # what holds data on the copy: every mount made, less the top levels of btrfs that are only mounted to make subvolumes
    carried |= made - tops - set(OS_MOUNTS) - {None, ''}
    for m in hostconfig.build(conn, src['name']).get('mounts') or []:
        if m['kind'] == 'network':
            not_carried.append(f'{m["target"]} ({m["fstype"]}): a network mount. Add it by hand once the copy can reach the server')
        elif m['kind'] in ('device', 'zfs', 'derived') and m['target'] not in made and not any(m['target'] in x for x in not_carried):
            live = next((x.get('source') or '' for x in src['mounts'] if x['target'] == m['target']), '')
            md = re.match(r'/dev/md[/\w-]*', live)
            not_carried.append(f'{m["target"]} ({m["fstype"]}): ' + (f'on the mdadm array {md[0]}, which the copy does not make. Create it by hand, rescan, and copy again'
                                                                       if md else 'not made on the target by this. Stage it by hand'))
    return tasks


def skip_names(value) -> str:
    """The packages to leave out, as the packages step takes them: names joined by commas. The form sends what was typed
    ("vim, docker-ce") or a list, the command line a comma list."""
    if value is None:
        return ''
    if isinstance(value, str):
        value = re.split(r'[,\s]+', value)
    if not isinstance(value, (list, tuple)) or not all(isinstance(x, str) for x in value):
        raise ValueError('skip is a list of package names, or one text of names separated by commas')
    return ','.join(x.strip() for x in value if x.strip())


def build(conn: Conn, source: str, target: str, *, packages: bool = True, skip: str | list = '', accounts: bool = True, shares: bool = True,
          storage: dict | str = 'auto', files: str | list = 'none', mode: str = 'test', snapshots: bool = True, services: bool = True) -> dict:
    skip = skip_names(skip)
    if mode not in MODES:
        raise ValueError(f'mode is test or migrate, not {mode}')
    if isinstance(files, str) and files not in LEVELS:
        raise ValueError(f'files is one of {", ".join(LEVELS)}, or a list of folders')
    src, tgt = _host(conn, source), _host(conn, target)
    if src['name'].lower() == tgt['name'].lower():
        raise ValueError('the source and the target are the same host')
    rec = hostconfig.build(conn, src['name'])
    stamp = dt.datetime.now().strftime('%Y%m%d-%H%M')     # a second copy the same day must not find this one's snapshot
    risks, notes, not_carried = [], [], []
    title = f'Copy {src["name"]} to {tgt["name"]}'
    before = _snapshot_tasks(conn, tgt, 'before', stamp, notes, risks) if snapshots else []
    if not snapshots:
        risks.append({'level': 'warn', 'id': 'no-snapshot', 'text': 'no snapshot before or after: chosen'})
    tasks = list(before)
    pk = pkglist.for_host(conn, src['name'])
    if packages:
        if pk:
            tasks.append({'type': 'packages', 'host': tgt['name'], 'params': {'from_host': src['name'], 'skip': skip, 'apps': True}})
        else:
            not_carried.append(f'packages: {src["name"]} has no package list. Scan it again with this version')
    if accounts:
        tasks.append({'type': 'accounts', 'host': tgt['name'], 'params': {'from_host': src['name'], 'homes': True}})
    carried = set()
    tasks += _storage(conn, src, tgt, storage, notes, risks, not_carried, carried)
    pkt = next((t for t in tasks if t['type'] == 'packages'), None)
    if pkt:      # the tools the storage steps run, which a minimal cloud image may lack: the packages step comes first
        pkt['params']['also'] = ','.join(tools_for(tasks, (pkglist.for_host(conn, tgt['name']) or {}).get('pm')))
    if shares and steps_clone._share_files(rec):
        tasks.append({'type': 'config-files', 'host': tgt['name'], 'params': {'from_host': src['name']}})
        if mode == 'test':
            notes.append('the copy serves the same shares (NFS, Samba): keep it where the clients of the source cannot reach it, as on an isolated or NAT network')
    if services:
        from . import steps_services
        if steps_services.for_host(conn, src['name']):
            tasks.append({'type': 'services', 'host': tgt['name'], 'params': {'from_host': src['name'], 'timers': mode == 'migrate'}})
            if mode == 'test':
                notes.append(f'services: what {src["name"]} enables is started, less timers and anything that sends data off the machine')
        else:
            not_carried.append(f'services: {src["name"]} has no list of services. Scan it again with this version')
    plans = {'changes': {'name': title, 'notes': f'{mode} copy, made by storageforge-index clone', 'tasks': tasks}}

    paths = []
    if files != 'none':
        mounts = [m['target'] for m in rec.get('mounts') or [] if m['kind'] == 'device']
        homes = sorted({u['home'] for u in (rec.get('accounts') or {}).get('users') or [] if (u.get('home') or '').startswith('/home/')})
        paths = list(files) if isinstance(files, list) else sorted(set(mounts) | carried | ({'/home'} if homes else set()))
        steps = []
        for p in paths:
            if not p.startswith('/'):
                raise ValueError(f'{p} is not a full path')
            steps.append({'method': 'copy', 'src': {'host': src['name'], 'path': p}, 'dst': {'host': tgt['name'], 'path': p},
                          'excludes': (CACHES + (KEEP_LOGINS if mode == 'test' else [])) if p == '/home' or p.startswith('/home/') else [],
                          'options': {'keep_replaced': True, 'dirs_only': files == 'structure', 'one_fs': True}})
        if steps:
            plans['files'] = {'name': f'{title}: files', 'steps': steps}
            here = {m['target']: m for m in tgt['mounts']}
            busy = [f'{p} ({(here[p].get("used") or 0) // 2**30} GiB used)' for p in paths if p in here and (here[p].get('used') or 0) > 2**30]
            risks.append({'level': 'warn', 'id': 'files-replaced', 'text': 'files: a file of the same name on the target is replaced, and the one that was there is kept '
                          'beside it as <name>.sf-replaced-<date>. Nothing is deleted' + (f'. Already holding data: {", ".join(busy)}' if busy else '')})
            if files == 'structure':
                notes.append('structure: folders with their owners and modes, and no files')
            if any(p == '/home' or p.startswith('/home/') for p in paths):
                if mode == 'test':
                    notes.append(f'home folders: each .ssh/authorized_keys of {tgt["name"]} stays as it is, so whoever set the copy up '
                                 'can still log in, the controller too. Private keys in .ssh are copied with the rest')
                else:
                    risks.append({'level': 'warn', 'id': 'logins-replaced', 'text': f'home folders: each .ssh/authorized_keys of {src["name"]} replaces the one on '
                                  f'{tgt["name"]} (kept beside it as authorized_keys.sf-replaced-<date>). The key the controller uses for {tgt["name"]} '
                                  'must be in the one from the source, or scans and the console lose it'})
    if snapshots and before:
        after = _snapshot_tasks(conn, tgt, 'after', stamp, notes, risks)
        if after:
            # Phase 4b: hold clone ZFS snapshots so retention expiry cannot remove them prematurely
            holds = [{'type': 'zfs-hold', 'host': t['host'], 'params': {'snapshot': f'{t["params"]["dataset"]}@{t["params"]["name"]}', 'tag': 'sf-clone'}}
                     for t in before + after if t['type'] == 'zfs-snapshot']
            plans['after'] = {'name': f'{title}: snapshot after', 'tasks': after + holds}

    # Phase 3d: LUKS vault-backed keys when present, otherwise explicit owner custody note
    try:
        src_cfg = hostconfig.build(conn, src['name'])
    except Exception:
        src_cfg = {'crypt': []}
    for cr in src_cfg.get('crypt') or []:
        cname = cr.get('name') or 'crypt'
        vault_secret = conn.scalar("SELECT name FROM device_credentials WHERE name IN (:a, :b) AND username = 'secret' LIMIT 1",
                                   {'a': f'luks-{cname}', 'b': f'{src["name"]}-{cname}'})
        if vault_secret:
            notes.append(f'LUKS {cname}: vault holds {vault_secret}; stage luks-format/luks-open using --secrets-stdin on {tgt["name"]}')
        else:
            not_carried.append(f'LUKS {cname}: key stays with the owner (by hand, or add vault secret luks-{cname})')

    fresh = [f'{m["target"]} ({(m.get("used") or 0) // 2**30} GiB)' for m in tgt['mounts']
             if m['target'] not in OS_MOUNTS and (m.get('fstype') or '') in ('ext4', 'xfs', 'btrfs', 'zfs', 'f2fs') and (m.get('used') or 0) > 2**30]
    if fresh:
        risks.append({'level': 'warn', 'id': 'not-fresh', 'text': f'{tgt["name"]} is not freshly installed: it holds data on {", ".join(fresh[:6])}. The copy adds to it'})
    from . import workloads
    tgt_lc = tgt['name'].lower()
    tgt_short = tgt_lc.split('.', 1)[0]
    is_vm = any((w.get('name') or '').lower() in (tgt_lc, tgt_short)
                for w in workloads.listing(conn).get('workloads') or [] if w.get('kind') == 'vm')
    isolation = {'sshd_authorized_keys': 'kept' if mode == 'test' else 'replaced',
                 'outward_services': 'excluded' if mode == 'test' else 'enabled',
                 'timers': 'excluded' if mode == 'test' else 'enabled',
                 'network': 'sf-isolated' if mode == 'test' and is_vm else 'standalone'}
    if mode == 'migrate':
        notes.append(f'migration: when the copy is checked, stop what writes on {src["name"]}, run the files plan again for what changed, then run cutover to {tgt["name"]}')
    else:
        notes.append(f'test: the copy stays isolated ({isolation["network"]}). Jobs, timers and network mounts of {src["name"]} are not copied, so it can\'t write to its backup targets')
    there = pkglist.for_host(conn, tgt['name']) or {}
    if pk and pk.get('arch') and there.get('arch') and pk['arch'] != there['arch']:
        risks.append({'level': 'warn', 'id': 'arch-change', 'text': f'{src["name"]} is {pk["arch"]} and {tgt["name"]} {there["arch"]}: packages are '
                      f'installed by name, built for {there["arch"]}, but programs not from a package (in /usr/local, /opt or a home folder) '
                      f'and container images built for {pk["arch"]} are copied as they are and will not run there'})
    if pk and pk.get('foreign'):
        not_carried.append(f'{len(pk["foreign"])} package(s) from no package source (the AUR, a local file): {", ".join(pk["foreign"][:8])}')
    order = {'crit': 0, 'warn': 1, 'note': 2}
    crit_ids = [r['id'] for r in risks if r['level'] == 'crit']
    if crit_ids and 'changes' in plans:
        plans['changes']['require_accept'] = crit_ids
    return {'source': src['name'], 'target': tgt['name'], 'mode': mode, 'files': files, 'paths': paths, 'plans': plans, 'isolation': isolation,
            'risks': sorted(risks, key=lambda r: order.get(r['level'], 3)), 'notes': notes, 'not_carried': not_carried}


def save(conn: Conn, built: dict, actor: str, accepted: list[str] | None = None) -> dict:
    """Save the plans. A name already taken gets the date and time on the end, then a number if that is taken too."""
    from . import moves
    stamp = dt.datetime.now().strftime('%Y-%m-%d %H%M')
    out = {}
    for key in ('changes', 'files', 'after'):
        body = built['plans'].get(key)
        if not body:
            continue

        def taken(name):
            return conn.scalar('SELECT 1 FROM change_plans WHERE lower(name) = lower(:n)' if key != 'files' else
                               'SELECT 1 FROM move_plans WHERE lower(name) = lower(:n)', {'n': name})
        name, n = body['name'], 1
        while taken(name):
            n += 1
            tail = f' {stamp}' + (f' ({n - 1})' if n > 2 else '')
            name = body['name'][:80 - len(tail)] + tail
        body = {**body, 'name': name}
        if key == 'changes' and accepted:       # what the preview showed and the person named: the apply passes these as --accept
            body['accepted'] = [a for a in accepted if a in (body.get('require_accept') or [])]
        out[key] = (moves.save_plan if key == 'files' else changes.save_plan)(conn, body, actor)
    return out


def report(conn: Conn, source: str, target: str, before_config_id: int | None = None) -> dict:
    """Phase 4b: Before-and-after 'what changed' report comparing target config history, packages and services against source."""
    hs = changes.hosts(conn)
    src = changes.find_host(hs, source)
    tgt = changes.find_host(hs, target)
    if not src or not tgt:
        raise LookupError(f'{target if not tgt else source} has not been scanned')
    versions = hostconfig.versions(conn, tgt['name'])
    cfg_diffs = []
    if len(versions) >= 2 or (before_config_id and versions):
        after_v = hostconfig.get(conn, versions[0]['config_id'])
        before_v = hostconfig.get(conn, before_config_id) if before_config_id else hostconfig.get(conn, versions[-1]['config_id'])
        if before_v and after_v:
            cfg_diffs = hostconfig.diff(before_v['body'], after_v['body'])
    src_pk, tgt_pk = pkglist.for_host(conn, src['name']), pkglist.for_host(conn, tgt['name'])
    pkg_diff = pkglist.compare(src_pk, tgt_pk) if src_pk and tgt_pk else None
    src_sv = steps_services.for_host(conn, src['name'])
    svc_take, svc_left = steps_services.choose(src_sv, timers=True)
    return {
        'source': src['name'], 'target': tgt['name'],
        'config_diffs': cfg_diffs,
        'packages': pkg_diff,
        'services_expected': [s['unit'] for s in svc_take],
        'services_excluded': [{'unit': u, 'why': w} for u, w in svc_left],
    }


def _files_plan(conn: Conn, src: str, tgt: str) -> dict | None:
    """The Moves plan the copy saved for user files (clone.save names it '<title>: files', with a date when taken), newest first.
    Run again it copies only what changed since, which is the last delta sync of a cutover."""
    head = f'Copy {src} to {tgt}: files'.lower()
    rows = [r for r in conn.all('SELECT plan_id, name FROM move_plans ORDER BY plan_id DESC') if str(r[1]).lower().startswith(head)]
    return {'id': rows[0][0], 'name': rows[0][1]} if rows else None


def _save_named(conn: Conn, plan: dict, actor: str) -> int:
    """Saved under its name, over an earlier cutover of the same two hosts: staging the cutover again gives the plans as they are now."""
    pid = conn.scalar('SELECT plan_id FROM change_plans WHERE lower(name) = lower(:n)', {'n': plan['name']})
    return changes.save_plan(conn, plan, actor, pid)


def cutover(conn: Conn, source: str, target: str, actor: str) -> dict:
    """Phase 5: the migration cutover, as plans run in order. First a change plan stops, on the source, the services the copy
    takes over, so nothing writes there any more; then the copy's files Moves plan again, for the last delta; then the cutover
    plan starts those services on the target. Renaming the source, moving its address and `hosts rekey` have no step: the cutover
    plan's notes say them, in order, as the last thing to do."""
    hs = changes.hosts(conn)
    src = changes.find_host(hs, source)
    tgt = changes.find_host(hs, target)
    if not src or not tgt:
        raise LookupError(f'{target if not tgt else source} has not been scanned')
    if src['name'] == tgt['name']:
        raise ValueError('pick another host for cutover')
    src_sv = steps_services.for_host(conn, src['name'])
    if not src_sv:
        raise ValueError(f'{src["name"]} has no service list: scan it first')
    s, t = src['name'], tgt['name']
    take, _ = steps_services.choose(src_sv, timers=True)
    # unit-state only knows systemd services, and never stops how the host is reached; a timer is stopped by hand
    systemd = src_sv.get('init') == 'systemd'
    units = [e['unit'] for e in take if systemd and changes.CHECKS['unit'].fullmatch(e['unit']) and not re.fullmatch(steps_services.OWN_WAY_IN, e['unit'])]
    timers = [e['unit'] for e in take if systemd and e['unit'].endswith('.timer')]
    order, last = [], []
    if timers:
        last.append(f'Before the first plan, on {s}: systemctl stop {" ".join(timers)} (a timer has no step of its own yet).')
    if units:
        stop = {'name': f'Cutover {s} -> {t}: stop {s}'[:80],
                'notes': f'Stops on {s} what {t} takes over, so nothing writes there during the last sync. Nothing is disabled: '
                         f'a restart of {s} starts them again, which is why {s} is renamed and retired after the cutover.',
                'tasks': [{'type': 'unit-state', 'host': s, 'params': {'unit': u, 'state': 'stopped'}} for u in units]}
        order.append({'kind': 'changes', 'id': _save_named(conn, stop, actor), 'name': stop['name'], 'what': f'stop the services on {s}'})
    elif not systemd:
        last.append(f'Stop the services on {s} by hand first: it starts them with {src_sv.get("init") or "an init"} the controller has no stop step for.')
    files = _files_plan(conn, s, t)
    if files:
        order.append({'kind': 'moves', 'id': files['id'], 'name': files['name'], 'what': 'copy what changed since, the last delta sync'})
    else:
        last.append(f'No files plan of a copy from {s} to {t} was found: sync the user files again by hand before going on.')
    plan = {'name': f'Cutover {s} -> {t}'[:80],
            'tasks': [{'type': 'services', 'host': t, 'params': {'from_host': s, 'timers': True},
                       'note': f'Enable timers and outward services on {t} after stopping them on {s}'}]}
    steps = [f'{i}. {"Change" if o["kind"] == "changes" else "Moves"} plan #{o["id"]} "{o["name"]}": {o["what"]}' for i, o in enumerate(order, 1)]
    n = len(steps) + 1
    plan['notes'] = (' '.join(last) + ' ' if last else '') + ' '.join(steps + [
        f'{n}. This plan: start them on {t}.',
        f'{n + 1}. Rename {s} (hostnamectl set-hostname {s}-old) rather than wipe it, and move its address and DNS names to {t}.',
        f'{n + 2}. storageforge-index hosts rekey {s}, since its address now answers with {t}\'s host keys, then scan both hosts again.'])
    pid = _save_named(conn, plan, actor)
    order.append({'kind': 'changes', 'id': pid, 'name': plan['name'], 'what': f'start the services on {t}'})
    return {'plan_id': pid, 'source': s, 'target': t, 'plan': plan, 'order': order}


def bare_metal_restore_script(qcow2_path: str, target_dev: str) -> str:
    """Phase 7: Live-environment commands to write a captured qcow2 image back to a bare-metal disk."""
    q = shlex.quote
    return (
        '#!/usr/bin/env bash\nset -euo pipefail\n'
        f'IMG={q(qcow2_path)}\nDEV={q(target_dev)}\n'
        'test -b "$DEV" || { echo "target block device not found: $DEV" >&2; exit 1; }\n'
        'qemu-img convert -p -O raw -- "$IMG" "$DEV"\n'
        'partprobe "$DEV" || true\n'
        'echo "written $IMG to $DEV; reinstall GRUB/efibootmgr from chroot before rebooting"\n'
    )


def disk_image(conn: Conn, source: str, dest_path: str, source_dev: str = '/dev/vda', fmt: str = 'qcow2', fix_boot: bool = True, live_target: str = '/dev/sda', actor: str = 'web') -> dict:
    """Phase 7: Save a disk-image plan (snapshot -> qcow2 + boot fixup) and bare-metal live restore script."""
    hs = changes.hosts(conn)
    src = changes.find_host(hs, source)
    if not src:
        raise LookupError(f'{source} has not been scanned')
    plan = {'name': f'Disk image {src["name"]}'[:80], 'tasks': [{'type': 'disk-image', 'host': src['name'],
            'params': {'source_dev': source_dev, 'dest': dest_path, 'format': fmt, 'fix_boot': bool(fix_boot)}}]}
    pid = changes.save_plan(conn, plan, actor)
    return {'plan_id': pid, 'source': src['name'], 'dest': dest_path, 'format': fmt,
            'bare_metal_script': bare_metal_restore_script(dest_path, live_target)}
