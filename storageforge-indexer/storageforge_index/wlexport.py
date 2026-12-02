"""Workload exports (roadmap section 6; infrastructure-platform-roadmap.md 7.5): a change plan's workload steps as Terraform or OpenTofu
(main.tf) and as a Puppet manifest, for the operator's own pipeline. Read straight from the plan, never from the Bash or from each other.

Terraform and OpenTofu take the same HCL: the providers are kreuzwerker/docker for containers and stacks, lxc/incus for Incus instances,
dmacvicar/libvirt for VMs and telmate/proxmox for Proxmox VE VMs. A VM's or an instance's cloud-init template comes from the renderer the
step uses (cloudinit.py, its export targets), so the export gives it the document the step's script gives it. Puppet uses puppetlabs-docker (docker::run, docker_compose) where it has a type, and exec with an unless guard
where there is none (Incus, LXC, libvirt), so a second run changes nothing.

What has no counterpart is said in a comment where it would be, never dropped silently: a firewall rule (allow_from) goes through
storageforge-fwrules, which neither tool drives. No export holds a secret: the steps that are exported carry none (a compose file with a
secret written into it is refused by its check), a VM's login key is a public key, and its password is a hash of nothing (randhash). A
template's password or file secret is left out, and a comment names the vault secret. Puppet never carries cloud-init text: its exec
commands are shell lines, so a comment says where the template is.

Apply inside StorageForge always goes through the signed runner; these files are for running elsewhere.
"""
from __future__ import annotations

import json
import re

from . import changes, cloudinit
from .steps_workloads import compose_model, incus_ports, labels_of, parse_publish
from .when import now_text

KINDS = ('container', 'stack', 'incus', 'lxc', 'vm-create', 'vm-iso', 'vm', 'pve-vm', 'pve-ct', 'xo-vm', 'libvirt-network', 'libvirt-pool')
TARGETS = ('terraform', 'opentofu', 'puppet')


REF = '@@ref '         # a value that is a reference to another resource, written bare. No value a step takes holds a space after @@ref


def _refs(text: str) -> str:
    return re.sub(r'"@@ref ([A-Za-z0-9_.]+)"', r'\1', text)


def _id(name: str) -> str:
    """A resource name HCL and Puppet both take."""
    s = re.sub(r'[^A-Za-z0-9_]', '_', name or 'x')
    return s if re.match(r'[A-Za-z_]', s) else f'w_{s}'


def _publish(text: str | None) -> list[dict]:
    """The container step's '127.0.0.1:8080:80/tcp,8443:443' as {ip, external, internal, protocol}."""
    return [{'ip': r['bind'], 'external': int(r['published']), 'internal': int(r['target']), 'protocol': r['proto']} for r in parse_publish(text)[0] if r['published']]


def _binds(text: str | None) -> list[dict]:
    out = []
    for part in filter(None, (text or '').split(',')):
        f = part.split(':')
        if len(f) >= 2:
            out.append({'host_path': f[0], 'container_path': f[1], 'read_only': 'ro' in (f[2] if len(f) > 2 else '').split(',')})
    return out


# ── one model of what each step makes, both renderers read it ───────
def model(plan: dict) -> list[dict]:
    """[{'kind', 'host', 'name', ...}] for the workload steps of a plan; other steps are listed as skipped."""
    out = []
    for t in changes.normalize(plan)['tasks']:
        p, k = t['params'], t['type']
        if k not in KINDS:
            out.append({'kind': 'skipped', 'step': k, 'host': t['host'], 'title': changes.title(t)})
            continue
        base = {'kind': k, 'host': t['host'], 'name': p.get('name') or '', 'step_id': t['id']}
        if k == 'container':
            out.append({**base, 'runtime': p['runtime'], 'image': p['image'], 'ports': _publish(p['publish']), 'volumes': _binds(p['binds']),
                        'restart': p['restart'] or 'unless-stopped', 'network': p['network'], 'labels': {'storageforge.managed': 'true'}})
        elif k == 'stack':
            m = compose_model(p['compose'])
            labels, _ = labels_of(p['labels'])
            services = []
            for sname, s in m['services'].items():
                services.append({'name': f'{p["name"]}-{sname}', 'service': sname, 'image': s['image'] or '',
                                 'ports': [{'ip': x['bind'], 'external': int(x['published']), 'internal': int(x['target'] or x['published']), 'protocol': x['proto']}
                                           for x in s['ports'] if x['published'].isdigit() and (x['target'] or x['published']).isdigit()],
                                 'volumes': [{'host_path': b['source'], 'container_path': b['target'], 'read_only': 'ro' in b['options'].split(',')} for b in s['binds']]})
            out.append({**base, 'runtime': p['runtime'], 'dir': p['dir'] or f'/srv/stacks/{p["name"]}', 'compose': p['compose'], 'services': services,
                        'labels': {'storageforge.managed': 'true', 'storageforge.stack': p['name'], **labels}, 'allow_from': p['allow_from']})
        elif k == 'incus':
            ports, _ = incus_ports(p['publish'])
            labels, _ = labels_of(p['labels'])
            config = {**({'limits.cpu': p['cpus']} if p['cpus'] else {}), **({'limits.memory': f'{p["memory_mb"]}MiB'} if p['memory_mb'] else {}),
                      **({'security.nesting': 'true'} if p['nesting'] else {}), **({'boot.autostart': 'true'} if p['autostart'] else {}),
                      'user.storageforge.managed': 'true', **{f'user.{a}': b for a, b in labels.items()}}
            out.append({**base, 'image': p['image'] or 'images:debian/13', 'type': 'virtual-machine' if p['type'] == 'vm' else 'container',
                        'profiles': [x for x in (p['profiles'] or 'default').split(',') if x], 'pool': p['pool'], 'network': p['network'], 'config': config,
                        'proxies': [{'name': f'sf-port-{x["proto"]}-{x["published"]}', 'listen': f'{x["proto"]}:{x["bind"]}:{x["published"]}',
                                     'connect': f'{x["proto"]}:127.0.0.1:{x["target"]}'} for x in ports], 'allow_from': p['allow_from'], 'params': p})
        elif k == 'lxc':
            out.append({**base, 'distro': p['distro'], 'release': p['release'], 'arch': p['arch'] or 'amd64', 'network': p['network'], 'bridge': p['bridge'],
                        'autostart': bool(p['autostart'])})
        elif k in ('pve-vm', 'pve-ct', 'xo-vm'):     # Puppet has no counterpart, and lists it as it lists a skipped step
            out.append({**base, 'name': p.get('name') or p.get('hostname') or '', 'params': p, 'step': k, 'title': changes.title(t)})
        elif k == 'libvirt-network':
            out.append({**base, 'mode': p.get('mode') or 'nat', 'bridge': p.get('bridge') or '', 'address': p.get('address') or '',
                        'dhcp': p.get('dhcp') or '', 'autostart': bool(p.get('autostart', True)), 'state': p.get('state') or 'present'})
        elif k == 'libvirt-pool':
            out.append({**base, 'pool_type': p.get('type') or 'dir', 'path': p.get('path') or '', 'source': p.get('source') or '',
                        'autostart': bool(p.get('autostart', True)), 'state': p.get('state') or 'present'})
        else:
            from . import steps_vm, steps_vmiso
            vm = {**base, 'vcpus': int(p.get('vcpus') or 2), 'memory_mb': int(p.get('ram_mb') or (4096 if k == 'vm-iso' else 2048)),
                  'network': p.get('network') or 'default', 'bridge': p.get('bridge') or '', 'pool': p.get('pool') or 'default'}
            if k == 'vm-create':
                img = steps_vm.IMAGES.get(p['image'])
                vm.update(source=p['image_url'] if p['image'] == 'custom' else (img[1] if img else ''), disk_gb=int(p['disk_gb'] or 20),
                          user=p['user'] or 'admin', ssh_key=p['ssh_key'], firmware=p['firmware'] or 'bios', image=p['image'] or '',
                          sudo=p['sudo'] or 'nopasswd', agent=bool(p.get('guest_agent')), params=p)
            elif k == 'vm-iso':
                iso = steps_vmiso.ISOS.get(p['iso'])
                vm.update(iso=p['iso_url'] if p['iso'] == 'custom' else '', iso_list=iso[1] if iso else '', disk_gb=int(p['disk_gb'] or 32), firmware=p['firmware'] or 'bios')
            else:
                vm.update(disk=p['disk'], disk_gb=0, firmware='bios')
            out.append(vm)
    return out


# ── HCL ─────────────────────────────────────────────────────────────
def _hstr(s) -> str:
    return json.dumps(str(s)).replace('${', '$${').replace('%{', '%%{')


def _hval(v, ind: str) -> str:
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if isinstance(v, int):
        return str(v)
    if isinstance(v, list):
        return '[' + ', '.join(_hval(x, ind) for x in v) + ']'
    if isinstance(v, dict):
        inner = ind + '  '
        return '{\n' + ''.join(f'{inner}{_hstr(k)} = {_hval(x, inner)}\n' for k, x in v.items()) + ind + '}'
    return _hstr(v)


def _block(head: str, body: list, ind: str = '') -> str:
    """body: [('attr', name, value) | ('block', head, body) | ('comment', text)]."""
    out = [f'{ind}{head} {{']
    inner = ind + '  '
    for item in body:
        if item[0] == 'attr':
            out.append(f'{inner}{item[1]} = {_hval(item[2], inner)}')
        elif item[0] == 'comment':
            out.append(f'{inner}# {item[1]}')
        else:
            out.append(_block(item[1], item[2], inner))
    out.append(f'{ind}}}')
    return '\n'.join(out)


def _docker_container(rid: str, name: str, image: str, ports, volumes, labels: dict, restart: str = 'unless-stopped', network: str = '') -> list[str]:
    body = [('attr', 'name', name), ('attr', 'image', f'{REF}docker_image.{rid}.image_id'), ('attr', 'restart', restart)]
    for p in ports:
        body.append(('block', 'ports', [('attr', 'internal', p['internal']), ('attr', 'external', p['external']), ('attr', 'ip', p['ip']), ('attr', 'protocol', p['protocol'])]))
    for v in volumes:
        body.append(('block', 'volumes', [('attr', 'host_path', v['host_path']), ('attr', 'container_path', v['container_path']), ('attr', 'read_only', v['read_only'])]))
    for k, v in labels.items():
        body.append(('block', 'labels', [('attr', 'label', k), ('attr', 'value', v)]))
    if network:
        body.append(('block', 'networks_advanced', [('attr', 'name', network)]))
    return [_block(f'resource "docker_image" "{rid}"', [('attr', 'name', image), ('attr', 'keep_locally', True)]), _block(f'resource "docker_container" "{rid}"', body)]


def _label(field) -> str:
    """A step's pinned template as the exports name it: web-base v3."""
    m = cloudinit.FIELD_RE.fullmatch(str(field or '').strip())
    return f'{m["name"]} v{m["version"]}' if m and m['version'] else str(field or '').strip()


def _templated(i: dict) -> bool:
    v = str(i['params'].get('cloudinit') or '').strip()
    return bool(v) and v.lower() != 'login-only'


def _line(text) -> str:
    return ' '.join(str(text).split())


def _rendered(conn, i: dict, target: str, hashed) -> dict:
    """A step's pinned template rendered for an export target, as the step renders it (cloudinit_store.render_step): {'files': its
    user-data and network-config as text, each slot a hash of nothing for its account (hashed(user)), 'notes': what is left out}, or
    {'error': why} when it cannot be rendered here (no database, a vault key changed since the plan was saved)."""
    from . import cloudinit_store
    try:
        r, _ = cloudinit_store.render_step(conn, i['params'], target)
        values, wanted = {}, ('user-data', 'network-config')       # meta-data is the provider's own
        for s in sorted({m.decode() for f in wanted for m in re.findall(rb'@@SF:([^@]*)@@', r.files[f] or b'')}):
            kind, _, user = s.partition(':')
            if kind != 'randhash':
                raise ValueError(f'its slot {s} is filled on the host only')
            values[s] = hashed(user)
        files = {f: cloudinit.fill(r.files[f], values).decode() if r.files[f] is not None else None for f in wanted}
    except (LookupError, ValueError) as e:
        return {'error': _line(cloudinit_store._problems(e))}
    return {'files': files, 'notes': [('comment', f'the cloud-init template {_label(i["params"]["cloudinit"])}, rendered as the step renders it')]
            + [('comment', _line(t)) for _, t in r.notes]}


def _cannot(i: dict, t: dict, then: str) -> list:
    return [('comment', f'the cloud-init template {_label(i["params"]["cloudinit"])} cannot be exported here: {t["error"]}. {then}')]


def terraform(plan: dict, target: str = 'terraform', conn=None) -> str:
    """conn: the controller's database, which holds the key of a VM login's hash of nothing (export_key). Without one the key is
    empty: the hash is still of no password, but the same plan gives the same one on every controller."""
    items = model(plan)
    keys = []

    def hashed(step_id: str, user: str) -> str:
        if not keys:        # made the first time an account needs it
            keys.append(cloudinit.export_key(conn) if conn is not None else b'')
        return cloudinit.export_randhash(keys[0], plan.get('id'), step_id, user)
    used = {i['kind'] for i in items}
    providers = []
    if used & {'container', 'stack'}:
        providers.append(('docker', 'kreuzwerker/docker', '~> 3.0'))
    if 'incus' in used:
        providers.append(('incus', 'lxc/incus', '~> 0.3'))
    if used & {'vm-create', 'vm-iso', 'vm', 'libvirt-network', 'libvirt-pool'}:
        providers.append(('libvirt', 'dmacvicar/libvirt', '~> 0.8'))
    if used & {'pve-vm', 'pve-ct'}:
        providers.append(('proxmox', 'telmate/proxmox', PROXMOX_VERSION))
    if 'xo-vm' in used:
        providers.append(('xenorchestra', 'vatesfr/xenorchestra', '~> 0.30'))
    tool = 'OpenTofu' if target == 'opentofu' else 'Terraform'
    cmd = 'tofu' if target == 'opentofu' else 'terraform'
    out = [f'# {tool} for the workloads of StorageForge change plan "{changes.one_line(plan["name"])}", generated {now_text()}.\n'
           f'#   {cmd} init && {cmd} plan        # read it first; StorageForge itself applies through its signed runner, not this\n'
           '# One provider block per kind: each points at the host its steps are on (docker over ssh://, an incus remote, qemu+ssh:// for libvirt).']
    if providers:
        out.append(_block('terraform', [('block', 'required_providers', [('attr', n, {'source': s, 'version': v}) for n, s, v in providers])]))
        of = {'docker': {'container', 'stack'}, 'incus': {'incus'}, 'libvirt': {'vm-create', 'vm-iso', 'vm', 'libvirt-network', 'libvirt-pool'},
              'proxmox': {'pve-vm', 'pve-ct'}, 'xenorchestra': {'xo-vm'}}
        for n, _, _ in providers:
            hosts = sorted({i['host'] for i in items if i['kind'] in of[n]})
            conf = {'docker': [('attr', 'host', f'ssh://root@{hosts[0]}')], 'libvirt': [('attr', 'uri', f'qemu+ssh://root@{hosts[0]}/system')],
                    'incus': [('comment', f'the default remote must be {hosts[0]} (incus remote add, then incus remote switch)')],
                    'proxmox': [('attr', 'pm_api_url', f'https://{hosts[0]}:8006/api2/json'),
                                ('comment', f'its API token comes from PM_API_TOKEN_ID and PM_API_TOKEN_SECRET in the environment; written for '
                                            f'telmate/proxmox {PROXMOX_VERSION}, whose attributes later releases rename')],
                    'xenorchestra': [('comment', f'set XOA_URL and XOA_TOKEN in the environment for connection {hosts[0]}')]}[n]
            if len(hosts) > 1:
                conf.append(('comment', f'its steps are on {", ".join(hosts)}: add an aliased provider for each host after the first, and a provider line to its resources'))
            out.append(_block(f'provider "{n}"', conf))
    for i in items:
        if i['kind'] == 'skipped':
            out.append(f'# step {i["step"]} on {i["host"]} ({i["title"]}) has no counterpart here, and is left out')
            continue
        rid = _id(f'{i["host"]}_{i["name"]}')
        if i['kind'] == 'container':
            out += _docker_container(rid, i['name'], i['image'], i['ports'], i['volumes'], i['labels'], i['restart'], i['network'])
        elif i['kind'] == 'stack':
            out.append(f'# stack {i["name"]}: each compose service as a container. The compose file itself is what StorageForge deploys, in {i["dir"]}')
            if i['allow_from']:
                out.append(f'# only {i["allow_from"]} may reach what it publishes: that rule is written by storageforge-fwrules, not here')
            for s in i['services']:
                out += _docker_container(_id(f'{rid}_{s["service"]}'), s['name'], s['image'], s['ports'], s['volumes'], {**i['labels'], 'com.docker.compose.service': s['service']})
        elif i['kind'] == 'incus':
            config, said = i['config'], []
            if _templated(i):       # in this block only: model()'s config is also Puppet's, whose -c words are a shell line
                t = _rendered(conn, i, 'tf-incus', lambda u, sid=i['step_id']: hashed(sid, u))
                if 'files' in t:
                    config = {**config, 'cloud-init.user-data': t['files']['user-data'],
                              **({'cloud-init.network-config': t['files']['network-config']} if t['files']['network-config'] is not None else {})}
                    said = t['notes']
                else:
                    said = _cannot(i, t, 'This instance gets no cloud-init from it')
            body = said + [('attr', 'name', i['name']), ('attr', 'image', i['image']), ('attr', 'type', i['type']), ('attr', 'profiles', i['profiles']),
                           ('attr', 'config', config)]
            if i['pool']:
                body.append(('block', 'device', [('attr', 'name', 'root'), ('attr', 'type', 'disk'), ('attr', 'properties', {'path': '/', 'pool': i['pool']})]))
            if i['network']:
                body.append(('block', 'device', [('attr', 'name', 'eth0'), ('attr', 'type', 'nic'), ('attr', 'properties', {'network': i['network']})]))
            for x in i['proxies']:
                body.append(('block', 'device', [('attr', 'name', x['name']), ('attr', 'type', 'proxy'), ('attr', 'properties', {'listen': x['listen'], 'connect': x['connect']})]))
            if i['allow_from']:
                body.append(('comment', f'only {i["allow_from"]} may reach its proxy ports: a fence storageforge-fwrules writes, not this'))
            out.append(_block(f'resource "incus_instance" "{rid}"', body))
        elif i['kind'] == 'lxc':
            out.append(f'# LXC container {i["name"]} on {i["host"]}: plain LXC has no provider. Use the Bash export, or Incus')
        elif i['kind'] == 'pve-vm':
            out += _proxmox(rid, i, conn, lambda u, sid=i['step_id']: hashed(sid, u))
        elif i['kind'] == 'pve-ct':
            out += _proxmox_ct(rid, i)
        elif i['kind'] == 'xo-vm':
            out += _xo_vm(rid, i, conn, lambda u, sid=i['step_id']: hashed(sid, u))
        elif i['kind'] == 'libvirt-network':
            if i['state'] == 'absent':
                out.append(f'# libvirt network {i["name"]} on {i["host"]}: state=absent removes a network; destroy it with Terraform state or use the Bash export')
            else:
                body = [('attr', 'name', i['name']), ('attr', 'mode', i['mode']), ('attr', 'autostart', i['autostart'])]
                if i['bridge']:
                    body.append(('attr', 'bridge', i['bridge']))
                if i['address']:
                    body.append(('attr', 'addresses', [i['address']]))
                if i['dhcp']:
                    body.append(('block', 'dhcp', [('attr', 'enabled', True)]))
                out.append(_block(f'resource "libvirt_network" "{rid}"', body))
        elif i['kind'] == 'libvirt-pool':
            if i['state'] == 'absent':
                out.append(f'# libvirt pool {i["name"]} on {i["host"]}: state=absent removes a pool; destroy it with Terraform state or use the Bash export')
            else:
                body = [('attr', 'name', i['name']), ('attr', 'type', i['pool_type'])]
                if i['path']:
                    body.append(('attr', 'path', i['path']))
                if i['source']:
                    body.append(('comment', f'source {i["source"]}: configure the provider source block for {i["pool_type"]} pools'))
                out.append(_block(f'resource "libvirt_pool" "{rid}"', body))
        else:
            out += _libvirt(rid, i, conn, lambda u, sid=i['step_id']: hashed(sid, u))
    return _refs('\n\n'.join(out)) + '\n'


def _libvirt(rid: str, i: dict, conn=None, hashed=None) -> list[str]:
    out = []
    disks = []
    if i['kind'] == 'vm-create':
        out.append(_block(f'resource "libvirt_volume" "{rid}_base"', [('attr', 'name', f'{i["name"]}-base.qcow2'), ('attr', 'pool', i['pool']), ('attr', 'source', i['source'])]))
        out.append(_block(f'resource "libvirt_volume" "{rid}_root"', [('attr', 'name', f'{i["name"]}-root.qcow2'), ('attr', 'pool', i['pool']),
                                                                        ('attr', 'base_volume_id', f'{REF}libvirt_volume.{rid}_base.id'), ('attr', 'size', i['disk_gb'] * 2**30)]))
        seed = [('attr', 'name', f'{i["name"]}-seed.iso'), ('attr', 'pool', i['pool'])]
        t = _rendered(conn, i, 'tf-libvirt', hashed) if _templated(i) else None
        if t and 'files' in t:      # the step's template, as its script writes it, with the export's hashes of nothing in its slots
            seed = t['notes'] + seed + [('attr', 'user_data', t['files']['user-data'])]
            if t['files']['network-config'] is not None:
                seed.append(('attr', 'network_config', t['files']['network-config']))
            ignore = [f'{REF}user_data', f'{REF}network_config']
        else:
            # vm-create's own document (Login only), with the export's hash of nothing in its slot
            ud = cloudinit.render(None, {'name': i['name'], 'user': i['user'], 'ssh_key': i['ssh_key'], 'sudo': i['sudo'], 'image': i['image'], 'guest_agent': i['agent']}, 'tf-libvirt')
            seed.append(('attr', 'user_data', cloudinit.fill(ud.files['user-data'], {f'randhash:{i["user"]}': hashed(i['user'])}).decode()))
            seed = (_cannot(i, t, 'This seed holds only the login') if t else []) + seed
            ignore = [f'{REF}user_data']
        # cloud-init reads its seed once, at first boot: a changed seed (a new template version, or this export's own fixes) must
        # not replace a running VM, so the seed and the domain ignore it. To give a VM a new seed, rebuild it on purpose.
        seed.append(('block', 'lifecycle', [('attr', 'ignore_changes', ignore)]))
        out.append(_block(f'resource "libvirt_cloudinit_disk" "{rid}_seed"', seed))
        disks.append([('attr', 'volume_id', f'{REF}libvirt_volume.{rid}_root.id')])
    elif i['kind'] == 'vm-iso':
        out.append(_block(f'resource "libvirt_volume" "{rid}_root"', [('attr', 'name', f'{i["name"]}-root.qcow2'), ('attr', 'pool', i['pool']), ('attr', 'size', i['disk_gb'] * 2**30)]))
        disks.append([('attr', 'volume_id', f'{REF}libvirt_volume.{rid}_root.id')])
        if i['iso']:
            disks.append([('attr', 'url', i['iso'])])
        else:
            out.append(f'# the ISO is the newest of its release in {i["iso_list"]}: give its URL to the second disk of {i["name"]}')
    else:
        disks.append([('attr', 'file', i['disk'])])
    body = [('attr', 'name', i['name']), ('attr', 'memory', i['memory_mb']), ('attr', 'vcpu', i['vcpus'])]
    if i['kind'] == 'vm-create':
        body.append(('attr', 'cloudinit', f'{REF}libvirt_cloudinit_disk.{rid}_seed.id'))
    if i.get('firmware', '').startswith('uefi'):
        body.append(('attr', 'firmware', '/usr/share/OVMF/OVMF_CODE.fd'))
        body.append(('comment', 'the firmware path differs between distributions: check it on the host'))
    for d in disks:
        body.append(('block', 'disk', d))
    body.append(('block', 'network_interface', [('attr', 'bridge', i['bridge'])] if i['bridge'] else [('attr', 'network_name', i['network'])]))
    body.append(('block', 'graphics', [('attr', 'type', 'spice'), ('attr', 'listen_type', 'address'), ('attr', 'listen_address', '127.0.0.1')]))
    body.append(('block', 'console', [('attr', 'type', 'pty'), ('attr', 'target_port', '0'), ('attr', 'target_type', 'serial')]))
    if i['kind'] == 'vm-create':
        body.append(('block', 'lifecycle', [('attr', 'ignore_changes', [f'{REF}cloudinit'])]))
    out.append(_block(f'resource "libvirt_domain" "{rid}"', body))
    return out


PROXMOX_VERSION = '3.0.1-rc4'       # telmate/proxmox: its 3.0 releases are all prereleases, which Terraform takes only by exact version
PVE_ATTRS = {'--ciuser': 'ciuser', '--ipconfig0': 'ipconfig0', '--nameserver': 'nameserver', '--searchdomain': 'searchdomain'}


def _snippet_storage(conn, host: str) -> str | None:
    """The storage of a Proxmox node a pve-vm step's script writes its snippets to when snippet_storage is empty, as the plan check
    names it from the node's last reading: the first active storage, by name, whose content holds snippets. None without a reading or
    such a storage."""
    if conn is None:
        return None
    from . import inframeasure
    node = (inframeasure.reading(conn, host) or {}).get('proxmox_node') or {}
    holding = sorted(s['name'] for s in node.get('storages') or [] if 'snippets' in (s.get('content') or []) and s.get('active'))
    return holding[0] if holding else None


def _proxmox(rid: str, i: dict, conn=None, hashed=None) -> list[str]:
    """A pve-vm step as a proxmox_vm_qemu: what qm create makes, and for a cloud image the qm set options the step's script sets
    (cloudinit's pve-native flavour). A template is the snippets the script writes, set as cicustom: their text is in locals, rendered as
    the step renders it, and they must be on the node before apply. The VM ignores changes to cicustom, as a libvirt VM ignores its seed."""
    from . import steps_vm
    p, out, said = i['params'], [], []
    image = p.get('source') != 'iso'
    attrs = [('attr', 'name', i['name']), ('attr', 'target_node', i['host'])]
    if str(p.get('vmid') or '').isdigit():
        attrs.append(('attr', 'vmid', int(p['vmid'])))
    attrs += [('attr', 'memory', int(p.get('memory_mb') or 2048)), ('attr', 'cores', int(p.get('cores') or 2)), ('attr', 'scsihw', 'virtio-scsi-single'),
              ('attr', 'qemu_os', p.get('ostype') or 'l26'), ('attr', 'agent', 1)]
    if p.get('onboot'):
        attrs.append(('attr', 'onboot', True))
    attrs += [('attr', 'vm_state', 'running' if p.get('start') else 'stopped'), ('attr', 'boot', 'order=scsi0' if image else 'order=scsi0;ide2')]
    disks = [('block', 'scsi', [('block', 'scsi0', [('block', 'disk', [('attr', 'storage', p.get('storage') or ''), ('attr', 'size', f'{int(p.get("disk_gb") or 32)}G')])])])]
    blocks = [('block', 'network', [('attr', 'model', 'virtio'), ('attr', 'bridge', p.get('bridge') or 'vmbr0')])]
    if not image:
        disks.append(('block', 'ide', [('block', 'ide2', [('block', 'cdrom', [('attr', 'iso', p.get('iso') or '')])])]))
    else:
        img = steps_vm.IMAGES.get(p.get('image') or '')
        said.append(('comment', f'the plan\'s script imports the cloud image {img[0] if img else p.get("image")} ({img[1] if img else "not in the catalog"}) as '
                                f'scsi0: this provider cannot import from a URL, so make a template VM from it on {i["host"]} and name it here with clone'))
        qm = cloudinit.render(None, p, 'pve-native').qm      # Login only's qm set options: Proxmox makes the seed from them
        attrs.append(('attr', 'os_type', 'cloud-init'))
        for o, v in zip(qm['set'][::2], qm['set'][1::2]):
            if o == '--ide2':
                disks.append(('block', 'ide', [('block', 'ide2', [('block', 'cloudinit', [('attr', 'storage', v.split(':')[0])])])]))
            elif o == '--serial0':
                blocks.append(('block', 'serial', [('attr', 'id', 0), ('attr', 'type', v)]))
            elif o == '--vga':
                blocks.append(('block', 'vga', [('attr', 'type', v)]))
            else:
                attrs.append(('attr', PVE_ATTRS[o], v))
        if qm['sshkeys']:
            attrs.append(('attr', 'sshkeys', qm['sshkeys']))
        if _templated(i):
            t = _rendered(conn, i, 'tf-pve', hashed)
            if 'files' in t:
                store = p.get('snippet_storage') or _snippet_storage(conn, i['host'])
                fixed = str(p.get('vmid') or '').isdigit()
                stem = f'sf-{p["vmid"]}-{i["name"]}' if fixed else f'sf-{i["name"]}'
                net = t['files']['network-config'] is not None
                snippets = [('attr', f'{rid}_user_data', t['files']['user-data'])] + ([('attr', f'{rid}_network_config', t['files']['network-config'])] if net else [])
                out.append(_block('locals', snippets))
                put = store or 'STORAGE'
                attrs.append(('attr', 'cicustom', f'user={put}:snippets/{stem}-user.yaml' + (f',network={put}:snippets/{stem}-net.yaml' if net else '')))
                where = (f'cicustom names snippets that must be on {i["host"]} before apply: local.{rid}_user_data goes to {put}:snippets/{stem}-user.yaml'
                         + (f' and local.{rid}_network_config to {put}:snippets/{stem}-net.yaml' if net else '') + ", root's alone")
                if not store:
                    where += (f'. No storage of {i["host"]} is known to hold snippets: put one whose content holds snippets in place of STORAGE, '
                              'or set the step\'s snippet storage and export again')
                elif fixed:
                    where += ". The plan's script writes the same files there itself"
                else:
                    where += (f". The plan's script names its files sf-VMID-{i['name']}-user.yaml with the VMID it chooses, so this export expects you to put "
                              'them at the cicustom path')
                said += t['notes'] + [('comment', where)]
                blocks.append(('block', 'lifecycle', [('attr', 'ignore_changes', [f'{REF}cicustom'])]))
            else:
                said += _cannot(i, t, 'This VM gets only the login')
    body = said + attrs + [('block', 'disks', disks)] + blocks
    out.append(_block(f'resource "proxmox_vm_qemu" "{rid}"', body))
    return out


def _proxmox_ct(rid: str, i: dict) -> list[str]:
    p = i['params']
    attrs = [('attr', 'hostname', p.get('hostname') or i['name']), ('attr', 'target_node', i['host']),
             ('attr', 'ostemplate', p.get('template') or ''), ('attr', 'cores', int(p.get('cores') or 2)),
             ('attr', 'memory', int(p.get('memory_mb') or 1024)), ('attr', 'unprivileged', bool(p.get('unprivileged', True))),
             ('attr', 'onboot', bool(p.get('onboot'))), ('attr', 'start', bool(p.get('start', True)))]
    if str(p.get('vmid') or '').isdigit():
        attrs.append(('attr', 'vmid', int(p['vmid'])))
    if p.get('ssh_key'):
        attrs.append(('attr', 'ssh_public_keys', p['ssh_key']))
    said = [('comment', f'root password comes from vault secret {p["password_secret"]} (not exported here)')] if p.get('password_secret') else []
    net = [('attr', 'name', 'eth0'), ('attr', 'bridge', p.get('bridge') or 'vmbr0'), ('attr', 'ip', p.get('ip') or 'dhcp')]
    if p.get('gateway'):
        net.append(('attr', 'gw', p['gateway']))
    blocks = [('block', 'rootfs', [('attr', 'storage', p.get('storage') or 'local-lvm'), ('attr', 'size', f'{int(p.get("disk_gb") or 8)}G')]),
              ('block', 'network', net)]
    return [_block(f'resource "proxmox_lxc" "{rid}"', said + attrs + blocks)]


def _xo_vm(rid: str, i: dict, conn=None, hashed=None) -> list[str]:
    p = i['params']
    said = [('comment', f'pool {p.get("pool") or "(default)"} on {i["host"]}: look up template/network/SR UUIDs via xenorchestra data sources')]
    attrs = [('attr', 'name_label', i['name']), ('attr', 'template', p.get('template') or ''),
             ('attr', 'memory_max', 2147483648), ('attr', 'cpus', 2)]
    if _templated(i):
        t = _rendered(conn, i, 'xo', hashed)
        if 'files' in t:
            said += t['notes']
            attrs.append(('attr', 'cloud_config', t['files']['user-data']))
            if t['files']['network-config'] is not None:
                attrs.append(('attr', 'cloud_network_config', t['files']['network-config']))
        else:
            said += _cannot(i, t, 'This VM gets no cloud-init from it')
    else:
        ud = cloudinit.render(None, {'name': i['name'], 'user': p.get('user') or 'admin', 'ssh_key': p.get('ssh_key') or '', 'sudo': p.get('sudo') or 'nopasswd'}, 'xo')
        attrs.append(('attr', 'cloud_config', cloudinit.fill(ud.files['user-data'], {f'randhash:{p.get("user") or "admin"}': hashed(p.get('user') or 'admin')}).decode()))
    return [_block(f'resource "xenorchestra_vm" "{rid}"', said + attrs)]


# ── Puppet ──────────────────────────────────────────────────────────
def _pq(s) -> str:
    return "'" + str(s).replace('\\', '\\\\').replace("'", "\\'") + "'"


def _pval(v) -> str:
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if isinstance(v, int):
        return str(v)
    if isinstance(v, list):
        return '[' + ', '.join(_pval(x) for x in v) + ']'
    return _pq(v)


def _resource(rtype: str, title: str, attrs: dict) -> str:
    width = max((len(k) for k in attrs), default=0)
    lines = [f'{rtype} {{ {_pq(title)}:'] + [f'  {k.ljust(width)} => {_pval(v)},' for k, v in attrs.items()] + ['}']
    return '\n'.join(lines)


def puppet(plan: dict) -> str:
    items = [{'kind': 'skipped', 'step': i['step'], 'host': i['host'], 'title': i['title']} if i['kind'] in ('pve-vm', 'pve-ct', 'xo-vm') else i for i in model(plan)]
    out = [f'# Puppet manifest for the workloads of StorageForge change plan "{changes.one_line(plan["name"])}", generated {now_text()}.\n'
           '# Needs the puppetlabs-docker module for containers and stacks. Incus, LXC and libvirt use exec with an unless guard: a second run changes nothing.\n'
           '#   puppet apply --noop this.pp        # read it first; StorageForge itself applies through its signed runner, not this']
    hosts = sorted({i['host'] for i in items if i['kind'] != 'skipped'})
    for host in hosts:
        body = []
        for i in [x for x in items if x.get('host') == host]:
            if i['kind'] == 'skipped':
                body.append(f'# step {i["step"]} ({i["title"]}) has no counterpart here, and is left out')
            elif i['kind'] == 'container':
                body.append(_resource('docker::run', i['name'], {'image': i['image'], 'ports': [f'{p["ip"]}:{p["external"]}:{p["internal"]}/{p["protocol"]}' for p in i['ports']],
                                                                 'volumes': [f'{v["host_path"]}:{v["container_path"]}{":ro" if v["read_only"] else ""}' for v in i['volumes']],
                                                                 'labels': [f'{k}={v}' for k, v in i['labels'].items()], 'restart': i['restart'],
                                                                 **({'net': i['network']} if i['network'] else {})}))
            elif i['kind'] == 'stack':
                labels = '{"services": {' + ', '.join(f'"{s["service"]}": {{"labels": {json.dumps(i["labels"])}}}' for s in i['services']) + '}}\n'
                body.append(_resource('file', i['dir'], {'ensure': 'directory', 'mode': '0750'}))
                body.append(_resource('file', f'{i["dir"]}/compose.yaml', {'ensure': 'file', 'content': i['compose'] + '\n'}))
                body.append(_resource('file', f'{i["dir"]}/storageforge.yaml', {'ensure': 'file', 'content': labels}))
                body.append(_resource('docker_compose', i['name'], {'ensure': 'present', 'compose_files': [f'{i["dir"]}/compose.yaml', f'{i["dir"]}/storageforge.yaml']}))
                if i['allow_from']:
                    body.append(f'# only {i["allow_from"]} may reach what stack {i["name"]} publishes: that rule is written by storageforge-fwrules, not here')
            elif i['kind'] == 'incus':
                args = ' '.join([f'-p {p}' for p in i['profiles']] + ([f'-s {i["pool"]}'] if i['pool'] else []) + ([f'-n {i["network"]}'] if i['network'] else [])
                                + (['--vm'] if i['type'] == 'virtual-machine' else []) + [f'-c {k}={v}' for k, v in i['config'].items()])
                if _templated(i):       # never in the exec: its command is a shell line on the node
                    body.append(f'# {_label(i["params"]["cloudinit"])} is the cloud-init of incus {i["name"]}: the Bash or Terraform export carries it')
                body.append(_resource('exec', f'incus {i["name"]}', {'command': f'incus launch {i["image"]} {i["name"]} {args}', 'unless': f'incus info {i["name"]}',
                                                                     'path': ['/usr/bin', '/usr/sbin', '/bin', '/sbin']}))
                for x in i['proxies']:
                    body.append(_resource('exec', f'incus {i["name"]} {x["name"]}', {'command': f'incus config device add {i["name"]} {x["name"]} proxy listen={x["listen"]} connect={x["connect"]}',
                                                                                     'unless': f'incus config device get {i["name"]} {x["name"]} listen',
                                                                                     'path': ['/usr/bin', '/usr/sbin', '/bin', '/sbin']}))
            elif i['kind'] == 'lxc':
                body.append(_resource('exec', f'lxc {i["name"]}', {'command': f'lxc-create -n {i["name"]} -t download -- --dist {i["distro"]} --release {i["release"]} --arch {i["arch"]}',
                                                                   'unless': f'lxc-info -n {i["name"]}', 'path': ['/usr/bin', '/usr/sbin', '/bin', '/sbin']}))
            elif i['kind'] == 'libvirt-network':
                if i['state'] == 'absent':
                    body.append(_resource('exec', f'libvirt-net-absent {i["name"]}', {
                        'command': f'virsh -c qemu:///system net-destroy {i["name"]} || true; virsh -c qemu:///system net-undefine {i["name"]}',
                        'onlyif': f'virsh -c qemu:///system net-info {i["name"]}', 'path': ['/usr/bin', '/usr/sbin', '/bin', '/sbin']}))
                else:
                    body.append(f'# libvirt network {i["name"]} ({i["mode"]}{", " + i["address"] if i["address"] else ""}): define its XML on {host} or use the Bash/Terraform export')
                    body.append(_resource('exec', f'libvirt-net-start {i["name"]}', {
                        'command': f'virsh -c qemu:///system net-start {i["name"]}' + (f' && virsh -c qemu:///system net-autostart {i["name"]}' if i['autostart'] else ''),
                        'unless': f'virsh -c qemu:///system net-info {i["name"]} | grep -q "Active:.*yes"',
                        'onlyif': f'virsh -c qemu:///system net-info {i["name"]}', 'path': ['/usr/bin', '/usr/sbin', '/bin', '/sbin']}))
            elif i['kind'] == 'libvirt-pool':
                if i['state'] == 'absent':
                    body.append(_resource('exec', f'libvirt-pool-absent {i["name"]}', {
                        'command': f'virsh -c qemu:///system pool-destroy {i["name"]} || true; virsh -c qemu:///system pool-undefine {i["name"]}',
                        'onlyif': f'virsh -c qemu:///system pool-info {i["name"]}', 'path': ['/usr/bin', '/usr/sbin', '/bin', '/sbin']}))
                else:
                    target_arg = f' --target {i["path"]}' if i['path'] else ''
                    body.append(_resource('exec', f'libvirt-pool {i["name"]}', {
                        'command': f'virsh -c qemu:///system pool-define-as {i["name"]} {i["pool_type"]}{target_arg} && virsh -c qemu:///system pool-start {i["name"]}'
                                   + (f' && virsh -c qemu:///system pool-autostart {i["name"]}' if i['autostart'] else ''),
                        'unless': f'virsh -c qemu:///system pool-info {i["name"]}', 'path': ['/usr/bin', '/usr/sbin', '/bin', '/sbin']}))
            else:
                net = f'bridge={i["bridge"]}' if i['bridge'] else f'network={i["network"]}'
                disk = (f'--disk path={i["disk"]},bus=virtio --import' if i['kind'] == 'vm'
                        else f'--disk pool={i["pool"]},size={i["disk_gb"]},format=qcow2,bus=virtio' + (f' --cdrom {i["iso"]}' if i['kind'] == 'vm-iso' and i.get('iso') else ''))
                body.append(_resource('exec', f'vm {i["name"]}', {
                    'command': f'virt-install --connect qemu:///system --name {i["name"]} --vcpus {i["vcpus"]} --memory {i["memory_mb"]} {disk} --network {net},model=virtio '
                               '--graphics spice,listen=127.0.0.1 --noautoconsole', 'unless': f'virsh -c qemu:///system dominfo {i["name"]}',
                    'path': ['/usr/bin', '/usr/sbin', '/bin', '/sbin'], 'timeout': 1800}))
                if i['kind'] == 'vm-create':
                    body.append(f'# VM {i["name"]} starts from a cloud image with a cloud-init seed: the Bash export does that part, and this exec only names the disk')
        out.append(f'node {_pq(host)} {{\n' + '\n'.join(body) + '\n}')      # not indented: a file's content is a string, and must stay as it is
    return '\n\n'.join(out) + '\n'


def render(plan: dict, target: str, conn=None) -> tuple[str, str]:
    """(file name, text)."""
    if target not in TARGETS:
        raise ValueError(f'the target is one of {", ".join(TARGETS)}')
    from .moves import slug
    if target == 'puppet':
        return f'workloads-{slug(plan["name"])}.pp', puppet(plan)
    return f'workloads-{slug(plan["name"])}.tf', terraform(plan, target, conn)
