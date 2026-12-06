"""One list of what runs on each host, whichever runtime it is on, read from the index: Docker and Podman from scans, VMs and
instances from measurements. Each mount is tied to the mount it sits on, so "what lives here?" covers VMs too. Findings are
things worth a look, said plainly, and a workload we could not read in full is `detail: False`, not clean.
"""
from __future__ import annotations

import re

from . import inframeasure, panels, pvenode, wlmanaged, wlread
from .db import Conn
from .paths import deepest
from .runtimes import docker

SOCKETS = ('/var/run/docker.sock', '/run/docker.sock', '/run/podman/podman.sock')
PANELS = panels.IMAGES
RISKY_CAPS = ('SYS_ADMIN', 'ALL', 'NET_ADMIN', 'SYS_MODULE', 'SYS_PTRACE', 'DAC_READ_SEARCH')


def _mounts_of(conn: Conn, host: str) -> list[tuple[str, str]]:
    return conn.all("""SELECT m.mount_point, m.filesystem_type FROM mounts m JOIN hosts h ON h.host_id = m.host_id
                       WHERE lower(h.hostname) = lower(:h) AND m.scan_state <> 'gone'""", {'h': host})


def sits_on(mounts: list, path: str | None) -> dict | None:
    """The mount a path is on: the deepest one above it."""
    if not path or not path.startswith('/'):
        return None
    best = deepest(mounts, path, key=lambda m: m[0])
    return {'mount': best[0], 'filesystem': best[1]} if best else None


def container_findings(c: dict) -> list[str]:
    out = []
    if c.get('privileged'):
        out.append('runs privileged, which is root on the host')
    if any(m.get('source') in SOCKETS for m in c.get('mounts') or []):
        out.append('mounts the container engine socket, which is root on the host')
    if c.get('network_mode') == 'host':
        out.append('uses the host network')
    risky = [cap for cap in c.get('cap_add') or [] if cap.replace('CAP_', '') in RISKY_CAPS]
    if risky:
        out.append('adds capabilities: ' + ', '.join(risky))
    for o in c.get('security_opt') or []:
        if o in ('label=disable', 'label:disable', 'apparmor=unconfined', 'apparmor:unconfined', 'seccomp=unconfined', 'seccomp:unconfined'):
            out.append(f'turns off confinement: {o}')
    return out


def _container(host, runtime, c, mounts, volumes, stack=None, user=None, host_networks=None) -> dict:
    vols = {v['name']: v for v in volumes}
    ms = []
    for m in c.get('mounts') or []:
        src = m.get('source') or (vols.get(m.get('name') or '') or {}).get('mountpoint')
        ms.append({'kind': m.get('type'), 'source': src, 'dest': m.get('dest'), 'rw': m.get('rw'), 'volume': m.get('name'), 'on': sits_on(mounts, src)})
    image = c.get('image') or ''
    panel = next((name for name, rx in PANELS if re.search(rx, image, re.I)), None)
    net_info = {n['name']: n for n in (host_networks or []) if isinstance(n, dict) and n.get('name')}
    raw_nets = c.get('networks') or []
    nets = []
    for n in raw_nets:
        if isinstance(n, dict) and n.get('name') in net_info:
            info = net_info[n['name']]
            nets.append({**n, 'driver': info.get('driver'), 'internal': bool(info.get('internal'))})
        else:
            nets.append(n)
    ports = c.get('ports') or []
    internal_only = (bool(nets) and c.get('network_mode') != 'host' and not ports
                     and all(isinstance(n, dict) and n.get('internal') is True for n in nets))
    return {'host': host, 'runtime': runtime, 'kind': 'container', 'name': c.get('name'), 'state': c.get('state'), 'image': image, 'digests': c.get('digests') or [], 'stack': stack, 'user': user,
            'mounts': ms, 'ports': ports, 'networks': nets, 'internal_only': internal_only, 'health': c.get('health'), 'panel': panel, 'detail': bool(c.get('detail')),
            'security': {k: c.get(k) for k in ('privileged', 'cap_add', 'cap_drop', 'security_opt', 'readonly_root', 'apparmor', 'selinux', 'network_mode')} if c.get('detail') else None,
            'labels': c.get('labels') or {}, 'restart': c.get('restart'), 'findings': container_findings(c)}


def _vm_findings(d: dict) -> list[str]:
    out = []
    for g in d.get('graphics') or []:
        listen = g.get('listen')
        if listen and listen not in ('127.0.0.1', '::1', 'localhost', 'none', 'socket'):
            out.append(f'{g.get("type")} console listens on {listen}')
    sec = d.get('seclabel') or {}
    if sec.get('type') == 'none':
        out.append('runs unconfined (no sVirt label)')
    if any(n.get('type') == 'bridge' for n in d.get('nics') or []):
        out.append('bridged: host INPUT firewall rules do not apply to its traffic')
    return out


def _pve_disk_on(mounts: list, storages: dict[str, dict], src: str | None) -> dict | None:
    if not src:
        return None
    if src.startswith('/'):
        return sits_on(mounts, src)
    if ':' not in src:
        return None
    sid = src.split(':', 1)[0]
    st = storages.get(sid)
    if not st:
        return None
    if st.get('path'):
        return sits_on(mounts, st['path']) or {'mount': st['path'], 'filesystem': st.get('type')}
    if st.get('pool'):
        pool = st['pool']
        hit = sits_on(mounts, '/' + pool.lstrip('/'))
        if hit and (hit['mount'] == '/' + pool.lstrip('/') or hit['filesystem'] == 'zfs'):
            return hit
        return {'mount': pool, 'filesystem': 'zfs'}
    if st.get('vgname'):
        loc = f"{st['vgname']}/{st['thinpool']}" if st.get('thinpool') else st['vgname']
        return {'mount': loc, 'filesystem': st.get('type') or 'lvm'}
    if st.get('datastore'):
        return {'mount': st['datastore'], 'filesystem': st.get('type') or 'pbs'}
    return None


def from_infra(host: str, m: dict, mounts: list) -> list[dict]:
    out = []
    for d in m.get('libvirt') or []:
        out.append({'host': host, 'runtime': 'libvirt', 'kind': 'vm', 'name': d.get('name'), 'state': d.get('state'), 'autostart': d.get('autostart'), 'vcpus': d.get('vcpus'), 'memory_mib': d.get('memory_mib'), 'firmware': d.get('firmware'), 'tpm': d.get('tpm'),
                    'mounts': [{'kind': 'disk', 'source': x.get('source'), 'dest': x.get('target'), 'format': x.get('format'), 'rw': not x.get('readonly'), 'on': sits_on(mounts, x.get('source'))} for x in d.get('disks') or [] if x.get('device') != 'cdrom'],
                    'networks': d.get('nics') or [], 'graphics': d.get('graphics') or [], 'ports': [], 'detail': not d.get('unreadable'), 'security': {'seclabel': d.get('seclabel')}, 'findings': _vm_findings(d) + wlread.disk_findings(m, d.get('disks') or []),
                    'disks': [{k: x.get(k) for k in ('target', 'device', 'bus', 'format', 'source', 'backing', 'readonly')} for x in d.get('disks') or []],
                    'snapshots': [{k: x.get(k) for k in ('name', 'state', 'parent', 'created', 'current', 'location', 'disk_only', 'description')} for x in d.get('snapshots') or []],
                    'agent': d.get('agent'), 'machine': d.get('machine'), 'cpu_mode': d.get('cpu_mode'), 'serial': d.get('serial'), 'osinfo': d.get('osinfo'), 'metadata_ns': d.get('metadata_ns') or []})
    for i in m.get('incus') or []:
        priv = (i.get('security') or {}).get('security.privileged') == 'true'
        devs = i.get('devices') or {}
        out.append({'host': host, 'runtime': 'incus', 'kind': 'vm' if i.get('type') == 'vm' else 'instance', 'name': i.get('name'), 'state': i.get('state'),
                    'mounts': [{'kind': 'disk', 'source': v.get('source') or v.get('pool'), 'dest': v.get('path'), 'on': sits_on(mounts, v.get('source'))} for v in devs.values() if v.get('type') == 'disk'],
                    'networks': [{'source': v.get('network') or v.get('parent'), 'type': v.get('nictype')} for v in devs.values() if v.get('type') == 'nic'], 'ports': [], 'detail': True, 'security': i.get('security') or {}, 'profiles': i.get('profiles') or [], 'devices': devs,
                    'findings': ['privileged instance'] if priv else []})
    for i in m.get('lxc') or []:
        has_cfg = bool(i.get('has_config'))
        lxc_mounts = [{'kind': 'bind', 'source': x.get('source'), 'dest': x.get('dest'), 'on': sits_on(mounts, x.get('source'))}
                      for x in i.get('mounts') or []]
        lxc_nets = [{'address': a} for a in i.get('ipv4') or []]
        for nic in i.get('nics') or []:
            lxc_nets.append({'type': nic.get('type'), 'source': nic.get('link'), 'mac': nic.get('hwaddr')})
        lxc_findings = []
        if has_cfg and not (i.get('idmap') or []):
            lxc_findings.append('privileged container')
        if has_cfg and i.get('apparmor') == 'unconfined':
            lxc_findings.append('turns off confinement: apparmor=unconfined')
        out.append({'host': host, 'runtime': 'lxc', 'kind': 'instance', 'name': i.get('name'), 'state': i.get('state'),
                    'mounts': lxc_mounts, 'networks': lxc_nets, 'ports': [], 'detail': has_cfg,
                    'security': {'idmap': bool(i.get('idmap')), 'apparmor': i.get('apparmor')} if has_cfg else None,
                    'findings': lxc_findings})
    pve_storages = {s['name']: s for s in ((m.get('proxmox_node') or {}).get('storages') or []) if isinstance(s, dict) and s.get('name')}
    for g in m.get('proxmox') or []:
        out.append({'host': host, 'runtime': 'proxmox', 'kind': 'vm' if g.get('kind') == 'qemu' else 'instance', 'name': g.get('name'), 'vmid': g.get('vmid'), 'state': g.get('state'), 'memory_mib': g.get('memory_mib'), 'vcpus': g.get('cores'),
                    'mounts': [{'kind': 'disk', 'source': x.get('source'), 'dest': x.get('target'), 'on': _pve_disk_on(mounts, pve_storages, x.get('source'))} for x in g.get('disks') or []],
                    'networks': g.get('nics') or [], 'ports': [], 'detail': True, 'managed_by': 'proxmox',
                    'security': {'unprivileged': g.get('unprivileged')}, 'findings': ['privileged container'] if g.get('kind') == 'lxc' and g.get('unprivileged') is False else []})
    for u in m.get('podman_rootless') or []:
        for c in u.get('containers') or []:
            out.append(_container(host, 'podman', c, mounts, [], user=u.get('user')))
    return out


RUNTIME_TOOLS = (('docker', 'docker'), ('podman', 'podman'), ('virsh', 'libvirt'), ('incus', 'incus'), ('lxc-ls', 'lxc'), ('qm', 'proxmox'), ('pct', 'proxmox'))


def runtimes_of(reading: dict | None, view: dict | list[dict] | None) -> list[str]:
    """What a host can run, from the tools its infra reading found and the container engines the last container read used."""
    tools = set((reading or {}).get('tools') or [])
    out = [rt for tool, rt in RUNTIME_TOOLS if tool in tools]
    views = view if isinstance(view, list) else ([view] if view else [])
    for v in views:
        if (v or {}).get('engine'):
            out.append(v['engine'])
    return list(dict.fromkeys(out))


def listing(conn: Conn, host: str | None = None) -> dict:
    """{'workloads': [...], 'hosts': [{'host', 'read': ..}]}. `read` says what each host's list is based on, so an empty list can be told from an unread one."""
    from . import apiviews

    names = [r[0] for r in conn.all('SELECT hostname FROM hosts ORDER BY hostname')]
    if host:
        names = [n for n in names if n.lower() == host.lower() or n.split('.')[0].lower() == host.lower()]
    views_by_host: dict[str, list[dict]] = {}
    for h in docker.listing(conn):
        views_by_host.setdefault(h['host'], []).append(h)
    managers = apiviews.managed_by_host(conn, names[0] if len(names) == 1 else None) if names else {}
    out, hosts = [], []
    for name in names:
        mounts = _mounts_of(conn, name)
        host_views = views_by_host.get(name) or []
        view = host_views[0] if host_views else None
        for v in host_views:
            for s in v['stacks']:
                for c in s['containers']:
                    out.append(_container(name, v['engine'] or 'docker', c, mounts, v['volumes'], stack=s.get('project'), host_networks=v.get('networks')))
        m = inframeasure.reading(conn, name)
        if m:
            out += from_infra(name, m, mounts)
        quadlet_infra = wlread.with_quadlets(out, name, (m or {}).get('quadlets') or [])      # .volume, .network, .image and .build: on the host, read-only
        wlmanaged.annotate(out, name, m, managers.get(name.lower()))
        proxmox = pvenode.is_proxmox_host(conn, name, m or {})
        engines = [{'engine': v['engine'], 'access': v['access'], 'root_dir': v['root_dir'], 'engine_settings': v['engine_settings'],
                    'networks': v.get('networks') or [], 'containers': v['containers'], 'running': v['running'], 'updated_at': v['updated_at']}
                   for v in host_views if v.get('engine')]
        hosts.append({'host': name, 'engine': (view or {}).get('engine'), 'engine_settings': (view or {}).get('engine_settings'),
                      'engines': engines, 'networks': (view or {}).get('networks') or [],
                      'containers_read_at': (view or {}).get('updated_at'), 'measured_at': (m or {}).get('measured_at'), 'measure_stale': (m or {}).get('stale'),
                      'proxmox': proxmox, 'runtimes': runtimes_of(m, host_views), 'quadlet_infra': quadlet_infra,
                      'proxmox_node': (m or {}).get('proxmox_node') if proxmox else None})
    from . import wlcapture
    wlcapture.annotate(conn, out)          # adopted workloads, with their drift against the capture
    return {'workloads': out, 'hosts': hosts}


def containers_with_how(conn: Conn, host: str, reading: dict | None = None):
    """Every container of a host with how it runs: the scan's stacks (the engine) and the rootless Podman of the reading
    ('rootless podman (user)'). Yields (container, how). The last reading is read when none is given."""
    for view in docker.listing(conn, host):
        for s in view['stacks']:
            for c in s['containers']:
                yield c, view.get('engine')
    m = (inframeasure.reading(conn, host) if reading is None else reading) or {}
    for u in m.get('podman_rootless') or []:
        for c in u.get('containers') or []:
            yield c, f'rootless podman ({u.get("user")})'


def containers_of(conn: Conn, host: str) -> list[dict]:
    """A host's containers as docker.py records them, for the exposure engine."""
    return [c for c, _ in containers_with_how(conn, host)]


def libvirt_of(conn: Conn, host: str | None = None) -> list[dict]:
    """Each libvirt host with its networks and pools, from its last infrastructure reading."""
    names = [r[0] for r in conn.all('SELECT hostname FROM hosts ORDER BY hostname')]
    if host:
        names = [n for n in names if n.lower() == host.lower() or n.split('.')[0].lower() == host.lower()]
    out = []
    for name in names:
        r = inframeasure.reading(conn, name)
        if not r or 'virsh' not in (r.get('tools') or []):
            continue
        out.append({'host': name, 'measured_at': r.get('measured_at'), 'stale': bool(r.get('stale')),
                    'networks': r.get('libvirt_networks') or [], 'pools': r.get('libvirt_pools') or [],
                    'vms': [d.get('name') for d in r.get('libvirt') or []]})
    return out
