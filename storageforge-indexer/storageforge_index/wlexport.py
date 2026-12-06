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
import shlex

from . import changes, cloudinit, pqpolicy
from .steps_workloads import compose_model, incus_ports, labels_of, parse_publish
from .when import now_text

KINDS = ('container', 'stack', 'incus', 'lxc', 'vm-create', 'vm-iso', 'vm', 'pve-vm', 'pve-ct', 'xo-vm',
         'libvirt-network', 'libvirt-pool', 'docker-daemon', 'runtime-install', 'workload-remove', 'managed-workload-remove')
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
        elif k == 'docker-daemon':
            from . import steps_dockerd
            settings = {sk: p.get(sk) for sk in steps_dockerd.SETTINGS if p.get(sk) not in (None, '')}
            out.append({**base, 'name': 'docker-daemon', 'settings': settings, 'move_data': bool(p.get('move_data')), 'title': changes.title(t)})
        elif k == 'runtime-install':
            out.append({**base, 'name': p.get('runtime') or '', 'runtime': p.get('runtime') or '', 'source': p.get('source') or 'distro',
                        'rootless': bool(p.get('rootless')), 'user': p.get('user') or '', 'title': changes.title(t)})
        elif k in ('workload-remove', 'managed-workload-remove'):
            # confirm is intentionally never exported
            out.append({**base, 'runtime': p.get('runtime') or '', 'name': p.get('name') or '', 'title': changes.title(t)})
        else:
            from . import steps_vm, steps_vmiso
            vm = {**base, 'vcpus': int(p.get('vcpus') or 2), 'memory_mb': int(p.get('ram_mb') or (4096 if k == 'vm-iso' else 2048)),
                  'network': p.get('network') or 'default', 'bridge': p.get('bridge') or '', 'pool': p.get('pool') or 'default'}
            if k == 'vm-create':
                img = steps_vm.IMAGES.get(p['image'])
                vm.update(source=p['image_url'] if p['image'] == 'custom' else (img[1] if img else ''),
                          sums_url='' if p['image'] == 'custom' else (img[2] if img else ''),
                          image_sha=p.get('image_sha') or '',
                          disk_gb=int(p['disk_gb'] or 20),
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


def _docker_ssh_pq(conn, host: str) -> list:
    """Post-quantum SSH policy for kreuzwerker/docker's ssh:// provider: strict hosts get PQ-only ssh_opts;
    hosts with a granted exception (or prefer policy) get a comment naming the exception and expiry, never a classical list."""
    if conn is not None:
        dec = pqpolicy.decision_for(conn, host, 'host', host)
        if dec['mode'] == 'prefer':
            if dec.get('exception'):
                import time as _time
                exp = _time.strftime('%Y-%m-%d', _time.gmtime(dec['until'])) if dec.get('until') else 'no expiry'
                return [('comment', f'host {host} has an SSH key-exchange exception (expires {exp}): no KexAlgorithms option is baked into this file')]
            return [('comment', f'host {host} uses the prefer SSH key-exchange policy: no KexAlgorithms option is baked into this file')]
    return [('attr', 'ssh_opts', ['-o', pqpolicy.option('strict', local=set(pqpolicy.PQ_KEX))])]


def terraform(plan: dict, target: str = 'terraform', conn=None) -> str:
    """conn: the controller's database, which holds the key of a VM login's hash of nothing (export_key). Without one the key is
    empty: the hash is still of no password, but the same plan gives the same one on every controller."""
    items = model(plan)
    keys = []

    def hashed(step_id: str, user: str) -> str:
        if not keys:        # made the first time an account needs it
            keys.append(cloudinit.export_key(conn) if conn is not None else b'')
        return cloudinit.export_randhash(keys[0], plan.get('id'), step_id, user)
    docker_items = [i for i in items if i['kind'] in ('container', 'stack') and i.get('runtime') != 'podman']
    libvirt_items = [i for i in items if i['kind'] in ('vm-create', 'vm-iso', 'vm', 'libvirt-network')
                     or (i['kind'] == 'libvirt-pool' and i.get('pool_type') == 'dir' and i.get('state') != 'absent')]
    used = {i['kind'] for i in items}
    providers = []
    if docker_items:
        providers.append(('docker', 'kreuzwerker/docker', '~> 3.0'))
    if 'incus' in used:
        providers.append(('incus', 'lxc/incus', '~> 0.3'))
    if libvirt_items:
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
        of = {'docker': lambda x: x['kind'] in ('container', 'stack') and x.get('runtime') != 'podman',
              'incus': lambda x: x['kind'] == 'incus',
              'libvirt': lambda x: x['kind'] in ('vm-create', 'vm-iso', 'vm', 'libvirt-network') or (x['kind'] == 'libvirt-pool' and x.get('pool_type') == 'dir' and x.get('state') != 'absent'),
              'proxmox': lambda x: x['kind'] in ('pve-vm', 'pve-ct'),
              'xenorchestra': lambda x: x['kind'] == 'xo-vm'}
        for n, _, _ in providers:
            hosts = sorted({i['host'] for i in items if of[n](i)})
            conf = {'docker': [('attr', 'host', f'ssh://root@{hosts[0]}')] + _docker_ssh_pq(conn, hosts[0]),
                    'libvirt': [('attr', 'uri', f'qemu+ssh://root@{hosts[0]}/system')],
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
            if i.get('runtime') == 'podman':
                out.append(f'# podman container {i["name"]} on {i["host"]}: Podman has no Terraform provider here; use the Bash or Puppet (Quadlet) export')
            else:
                out += _docker_container(rid, i['name'], i['image'], i['ports'], i['volumes'], i['labels'], i['restart'], i['network'])
        elif i['kind'] == 'stack':
            if i.get('runtime') == 'podman':
                out.append(f'# podman stack {i["name"]} on {i["host"]} (in {i["dir"]}): Podman compose has no Terraform provider here; use the Bash or Puppet export')
            else:
                out.append(f'# stack {i["name"]}: each compose service as a container. The compose file itself is what StorageForge deploys, in {i["dir"]}')
                if i['allow_from']:
                    out.append(f'# only {i["allow_from"]} may reach what it publishes: that rule is written by storageforge-fwrules, not here')
                for s in i['services']:
                    out += _docker_container(_id(f'{rid}_{s["service"]}'), s['name'], s['image'], s['ports'], s['volumes'], {**i['labels'], 'com.docker.compose.service': s['service']})
        elif i['kind'] == 'docker-daemon':
            out.append(f'# docker-daemon on {i["host"]} ({i["title"]}): daemon.json settings are host configuration, not Terraform resources; use the Bash or Puppet export')
        elif i['kind'] == 'runtime-install':
            out.append(f'# runtime-install ({i["runtime"]}) on {i["host"]}: host package installation has no Terraform counterpart; use the Bash or Puppet export')
        elif i['kind'] in ('workload-remove', 'managed-workload-remove'):
            out.append(f'# step {i["kind"]} ({i["runtime"]} {i["name"]} on {i["host"]}): delete the resource from Terraform config and run {cmd} apply, or use the Bash or Puppet export')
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
                tf_mode = 'none' if i['mode'] == 'isolated' else i['mode']
                body = [('attr', 'name', i['name']), ('attr', 'mode', tf_mode), ('attr', 'autostart', i['autostart'])]
                if i['bridge']:
                    body.append(('attr', 'bridge', i['bridge']))
                if i['address']:
                    body.append(('attr', 'addresses', [i['address']]))
                if i['dhcp']:
                    body.append(('comment', f'DHCP range {i["dhcp"]}: dmacvicar/libvirt only exposes dhcp.enabled; configure the exact range in XML or use the Bash export'))
                    body.append(('block', 'dhcp', [('attr', 'enabled', True)]))
                out.append(_block(f'resource "libvirt_network" "{rid}"', body))
        elif i['kind'] == 'libvirt-pool':
            if i['state'] == 'absent':
                out.append(f'# libvirt pool {i["name"]} on {i["host"]}: state=absent removes a pool; destroy it with Terraform state or use the Bash export')
            elif i['pool_type'] != 'dir':
                src_note = f' (source {i["source"]})' if i['source'] else ''
                out.append(f'# libvirt pool {i["name"]} on {i["host"]} (type {i["pool_type"]}{src_note}): dmacvicar/libvirt ~> 0.8 only exports dir pools faithfully; use the Bash or Puppet export')
            else:
                body = [('attr', 'name', i['name']), ('attr', 'type', 'dir')]
                if i['path']:
                    body.append(('attr', 'path', i['path']))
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
    pool = p.get('pool') or ''
    tmpl = p.get('template') or ''
    boot = p.get('boot', True)
    if isinstance(boot, str):
        boot = boot.lower() not in ('false', '0', 'no', '')
    out = []
    if pool:
        out.append(_block(f'data "xenorchestra_pool" "{rid}"', [('attr', 'name_label', pool)]))
    pool_attr = [('attr', 'pool_id', f'{REF}data.xenorchestra_pool.{rid}.id')] if pool else []
    out.append(_block(f'data "xenorchestra_template" "{rid}"', [('attr', 'name_label', tmpl)] + pool_attr))
    out.append(_block(f'data "xenorchestra_network" "{rid}"', [('comment', 'replace with the target network name_label on this pool'), ('attr', 'name_label', p.get('network') or 'Pool-wide network associated with eth0')] + pool_attr))
    out.append(_block(f'data "xenorchestra_sr" "{rid}"', [('comment', 'replace with the target storage repository name_label on this pool'), ('attr', 'name_label', p.get('sr') or 'Local storage')] + pool_attr))
    said = [
        ('comment', f'pool {pool or "(default)"} on {i["host"]}: template, network and SR UUIDs come from the xenorchestra data sources above'),
        ('comment', 'CPU count and memory_max are inherited from the template in StorageForge (set them explicitly if your provider version requires it)'),
    ]
    attrs = [
        ('attr', 'name_label', i['name']),
        ('attr', 'template', f'{REF}data.xenorchestra_template.{rid}.id'),
        ('attr', 'power_state', 'Running' if boot else 'Halted'),
    ]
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
    blocks = [
        ('block', 'network', [('attr', 'network_id', f'{REF}data.xenorchestra_network.{rid}.id')]),
        ('block', 'disk', [('attr', 'sr_id', f'{REF}data.xenorchestra_sr.{rid}.id'), ('attr', 'name_label', f'{i["name"]}-root'), ('attr', 'size', 20 * 2**30)]),
    ]
    out.append(_block(f'resource "xenorchestra_vm" "{rid}"', said + attrs + blocks))
    return out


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


_PUPPET_PATH = ['/usr/bin', '/usr/sbin', '/bin', '/sbin']


def _puppet_libvirt_net_xml(i: dict) -> str:
    import ipaddress
    lines = ['<network>', f'  <name>{i["name"]}</name>']
    if i['mode'] != 'isolated':
        lines.append(f'  <forward mode="{i["mode"]}"/>')
    if i['bridge']:
        lines.append(f'  <bridge name="{i["bridge"]}"/>')
    if i['address']:
        try:
            iface = ipaddress.ip_interface(i['address'])
            lines.append(f'  <ip address="{iface.ip}" netmask="{iface.network.netmask}">')
            if i['dhcp'] and '-' in i['dhcp']:
                start, _, end = i['dhcp'].partition('-')
                lines.append(f'    <dhcp><range start="{start.strip()}" end="{end.strip()}"/></dhcp>')
            lines.append('  </ip>')
        except ValueError:
            pass
    lines.append('</network>\n')
    return '\n'.join(lines)


def _puppet_docker_daemon(i: dict) -> list[str]:
    out = []
    if i['move_data']:
        out.append('# move_data is set: moving the existing Docker data directory must be done by the Bash export')
    want: dict = {}
    s = i['settings']
    if s.get('data_root'):
        want['data-root'] = s['data_root']
    if s.get('log_driver'):
        want['log-driver'] = s['log_driver']
    if s.get('log_max_size') or s.get('log_max_file'):
        lo = {}
        if s.get('log_max_size'):
            lo['max-size'] = s['log_max_size']
        if s.get('log_max_file'):
            lo['max-file'] = s['log_max_file']
        want['log-opts'] = lo
    if s.get('live_restore'):
        want['live-restore'] = str(s['live_restore']).lower() in ('on', 'true', '1', 'yes')
    if s.get('registry_mirrors'):
        want['registry-mirrors'] = [u for u in str(s['registry_mirrors']).split() if u]
    if s.get('storage_driver'):
        want['storage-driver'] = s['storage_driver']
    if s.get('no_new_privileges'):
        want['no-new-privileges'] = str(s['no_new_privileges']).lower() in ('on', 'true', '1', 'yes')
    if s.get('icc'):
        want['icc'] = str(s['icc']).lower() in ('on', 'true', '1', 'yes')
    want_json = json.dumps(want, sort_keys=True)
    merge_py = (
        'import json, os, sys; want = json.loads(sys.argv[1]); p = "/etc/docker/daemon.json"; '
        'doc = json.load(open(p)) if os.path.exists(p) else {}; '
        'lo = want.pop("log-opts", None); doc.update(want); '
        'lo and doc.setdefault("log-opts", {}).update(lo); '
        'os.makedirs("/etc/docker", exist_ok=True); '
        'tmp = p + ".sf.tmp"; json.dump(doc, open(tmp, "w"), indent=2); os.replace(tmp, p)'
    )
    check_py = (
        'import json, os, sys; want = json.loads(sys.argv[1]); p = "/etc/docker/daemon.json"; '
        'doc = json.load(open(p)) if os.path.exists(p) else {}; '
        'lo = want.pop("log-opts", None); '
        'ok = all(doc.get(k) == v for k, v in want.items()) and (not lo or all((doc.get("log-opts") or {}).get(k) == v for k, v in lo.items())); '
        'sys.exit(0 if ok else 1)'
    )
    out.append(_resource('exec', 'docker-daemon-merge', {
        'command': f'python3 -c {shlex.quote(merge_py)} {shlex.quote(want_json)} && systemctl reload-or-restart docker',
        'unless': f'python3 -c {shlex.quote(check_py)} {shlex.quote(want_json)}',
        'path': _PUPPET_PATH,
    }))
    out.append(_resource('service', 'docker', {'ensure': 'running', 'enable': True}))
    return out


def _puppet_runtime_install(i: dict) -> list[str]:
    from . import steps_runtime
    rt, src = i['runtime'], i['source']
    out = []
    if i['rootless']:
        out.append(f'# runtime-install ({rt}) rootless setup for {i["user"] or "user"} (subuid/subgid, linger): use the Bash export')
    if rt == 'docker' and src == 'vendor':
        fpr = steps_runtime.DOCKER_APT_FPR
        key_cmd = (
            'install -d -m 0755 /etc/apt/keyrings && '
            'curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc.tmp && '
            f'gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc.tmp | grep -q "fpr:::::::::{fpr}:" && '
            'mv -f /etc/apt/keyrings/docker.asc.tmp /etc/apt/keyrings/docker.asc'
        )
        out.append(_resource('exec', 'docker-vendor-key', {'command': key_cmd, 'creates': '/etc/apt/keyrings/docker.asc', 'path': _PUPPET_PATH}))
        out.append(_resource('package', 'docker-ce', {'ensure': 'installed'}))
        out.append(_resource('service', 'docker', {'ensure': 'running', 'enable': True}))
        return out
    pkg_map = {'docker': ('docker.io', 'docker'), 'podman': ('podman', None), 'incus': ('incus', 'incus'),
               'lxc': ('lxc', None), 'libvirt': ('libvirt-daemon-system', 'libvirtd')}
    pkg, svc = pkg_map.get(rt, (rt, None))
    out.append(_resource('package', pkg, {'ensure': 'installed'}))
    if svc:
        out.append(_resource('service', svc, {'ensure': 'running', 'enable': True}))
    return out


def _puppet_podman_container(i: dict) -> list[str]:
    from . import wlcapture
    w = {
        'host': i['host'], 'runtime': 'podman', 'name': i['name'], 'image': i['image'], 'restart': i['restart'],
        'ports': [{'host_ip': p['ip'], 'host_port': p['external'], 'port': p['internal'], 'proto': p['protocol']} for p in i['ports']],
        'mounts': [{'kind': 'bind', 'source': v['host_path'], 'dest': v['container_path'], 'rw': not v['read_only']} for v in i['volumes']],
        'networks': [{'name': i['network']}] if i['network'] and i['network'] != 'host' else [],
        'security': {'network_mode': 'host'} if i['network'] == 'host' else {},
        'labels': i['labels'],
    }
    unit_path = f'/etc/containers/systemd/{i["name"]}.container'
    return [
        _resource('file', unit_path, {'ensure': 'file', 'mode': '0644', 'content': wlcapture.quadlet(w)}),
        _resource('exec', f'podman-quadlet-reload {i["name"]}', {'command': 'systemctl daemon-reload', 'refreshonly': True, 'path': _PUPPET_PATH}),
        _resource('service', i['name'], {'ensure': 'running', 'enable': True}),
    ]


def _puppet_pve_ct(i: dict) -> list[str]:
    p = i['params']
    out = []
    hostname = p.get('hostname') or i['name']
    vmid = str(p.get('vmid') or '').strip()
    tmpl = p.get('template') or ''
    storage = p.get('storage') or 'local-lvm'
    disk_gb = int(p.get('disk_gb') or 8)
    cores = int(p.get('cores') or 2)
    mem = int(p.get('memory_mb') or 1024)
    bridge = p.get('bridge') or 'vmbr0'
    ip = p.get('ip') or 'dhcp'
    gw = p.get('gateway') or ''
    net0 = f'name=eth0,bridge={bridge},ip={ip}' + (f',gw={gw}' if gw else '')
    unpriv = 1 if p.get('unprivileged', True) else 0
    if p.get('password_secret'):
        out.append(f'# root password for pve-ct {hostname} comes from vault secret {p["password_secret"]} (never exported here)')
    key_arg = ''
    if p.get('ssh_key'):
        key_file = f'/etc/pve/sf-{_id(hostname)}.pub'
        out.append(_resource('file', key_file, {'ensure': 'file', 'mode': '0600', 'content': p['ssh_key'].strip() + '\n'}))
        key_arg = f' --ssh-public-keys {shlex.quote(key_file)}'
    use_id = vmid if vmid.isdigit() else '$(pvesh get /cluster/nextid)'
    cmd = (f'pct create {use_id} {shlex.quote(tmpl)} --hostname {shlex.quote(hostname)} --storage {shlex.quote(storage)} '
           f'--rootfs {shlex.quote(f"{storage}:{disk_gb}")} --cores {cores} --memory {mem} --net0 {shlex.quote(net0)} '
           f'--unprivileged {unpriv}' + (' --onboot 1' if p.get('onboot') else '') + key_arg)
    if p.get('start', True) and vmid.isdigit():
        cmd += f' && pct start {vmid}'
    unless = f'pct status {vmid}' if vmid.isdigit() else f'pct list | awk \'NR>1 && $NF=="{hostname}" {{f=1}} END {{exit !f}}\''
    out.append(_resource('exec', f'pve-ct {hostname}', {'command': cmd, 'unless': unless, 'path': _PUPPET_PATH}))
    return out


def _puppet_pve_vm(i: dict) -> list[str]:
    p = i['params']
    out = []
    name = i['name']
    vmid = str(p.get('vmid') or '').strip()
    mem = int(p.get('memory_mb') or 2048)
    cores = int(p.get('cores') or 2)
    ostype = p.get('ostype') or 'l26'
    bridge = p.get('bridge') or 'vmbr0'
    use_id = vmid if vmid.isdigit() else '$(pvesh get /cluster/nextid)'
    cmd = (f'qm create {use_id} --name {shlex.quote(name)} --memory {mem} --cores {cores} --scsihw virtio-scsi-single '
           f'--ostype {shlex.quote(ostype)} --net0 {shlex.quote(f"virtio,bridge={bridge}")}'
           + (' --onboot 1' if p.get('onboot') else ''))
    if p.get('source') != 'iso':
        out.append(f'# pve-vm {name}: cloud image import and cloud-init snippets are handled by the Bash or Terraform export')
    unless = f'qm status {vmid}' if vmid.isdigit() else f'qm list | awk \'NR>1 && $2=="{name}" {{f=1}} END {{exit !f}}\''
    out.append(_resource('exec', f'pve-vm {name}', {'command': cmd, 'unless': unless, 'path': _PUPPET_PATH}))
    return out


def _puppet_vm_create(i: dict, conn, hashed) -> list[str]:
    from . import steps_vm
    out = []
    name = i['name']
    base = f'/var/lib/libvirt/images/{name}-base.qcow2'
    disk = f'/var/lib/libvirt/images/{name}.qcow2'
    seed_dir = f'/var/lib/libvirt/images/{name}-seed'
    seed_iso = f'/var/lib/libvirt/images/{name}-seed.iso'
    fetch_fn = changes.bash_fn(steps_vm.BASH, 'sf_vm_fetch')
    fetch_head = 'doing() { :; }; ok() { :; }; conflict() { echo "conflict: $*" >&2; exit 1; }\n'
    fetch_cmd = (f'{fetch_head}{fetch_fn}'
                 f'sf_vm_fetch {shlex.quote(i["source"])} {shlex.quote(i.get("image_sha") or "")} '
                 f'{shlex.quote(i.get("sums_url") or "")} {shlex.quote(base)}')
    out.append(_resource('exec', f'vm-fetch {name}', {'command': fetch_cmd, 'creates': base, 'path': _PUPPET_PATH, 'timeout': 1800}))
    out.append(_resource('exec', f'vm-disk {name}', {
        'command': f'qemu-img create -f qcow2 -F qcow2 -b {shlex.quote(base)} {shlex.quote(disk)} {i["disk_gb"]}G',
        'creates': disk, 'path': _PUPPET_PATH,
    }))
    t = _rendered(conn, i, 'tf-libvirt', hashed) if _templated(i) else None
    if t and 'files' in t:
        user_data = t['files']['user-data']
        net_cfg = t['files']['network-config']
    else:
        ud = cloudinit.render(None, {'name': name, 'user': i['user'], 'ssh_key': i['ssh_key'], 'sudo': i['sudo'], 'image': i['image'], 'guest_agent': i['agent']}, 'tf-libvirt')
        user_data = cloudinit.fill(ud.files['user-data'], {f'randhash:{i["user"]}': hashed(i['user'])}).decode()
        net_cfg = None
    out.append(_resource('file', seed_dir, {'ensure': 'directory', 'mode': '0700'}))
    out.append(_resource('file', f'{seed_dir}/user-data', {'ensure': 'file', 'mode': '0600', 'content': user_data}))
    out.append(_resource('file', f'{seed_dir}/meta-data', {'ensure': 'file', 'mode': '0600', 'content': f'instance-id: {name}\nlocal-hostname: {name}\n'}))
    net_arg = ''
    if net_cfg is not None:
        out.append(_resource('file', f'{seed_dir}/network-config', {'ensure': 'file', 'mode': '0600', 'content': net_cfg}))
        net_arg = f' -N {shlex.quote(f"{seed_dir}/network-config")}'
    out.append(_resource('exec', f'vm-seed {name}', {
        'command': f'cloud-localds{net_arg} {shlex.quote(seed_iso)} {shlex.quote(f"{seed_dir}/user-data")} {shlex.quote(f"{seed_dir}/meta-data")}',
        'creates': seed_iso, 'path': _PUPPET_PATH,
    }))
    net = f'bridge={i["bridge"]}' if i['bridge'] else f'network={i["network"]}'
    out.append(_resource('exec', f'vm {name}', {
        'command': f'virt-install --connect qemu:///system --name {name} --vcpus {i["vcpus"]} --memory {i["memory_mb"]} '
                   f'--disk path={disk},bus=virtio --disk path={seed_iso},device=cdrom --import --network {net},model=virtio '
                   '--graphics spice,listen=127.0.0.1 --noautoconsole',
        'unless': f'virsh -c qemu:///system dominfo {name}', 'path': _PUPPET_PATH, 'timeout': 1800,
    }))
    return out


def puppet(plan: dict, conn=None) -> str:
    items = [{'kind': 'skipped', 'step': i['step'], 'host': i['host'], 'title': i['title']} if i['kind'] == 'xo-vm' else i for i in model(plan)]
    keys = []

    def hashed(step_id: str, user: str) -> str:
        if not keys:
            keys.append(cloudinit.export_key(conn) if conn is not None else b'')
        return cloudinit.export_randhash(keys[0], plan.get('id'), step_id, user)

    out = [f'# Puppet manifest for the workloads of StorageForge change plan "{changes.one_line(plan["name"])}", generated {now_text()}.\n'
           '# Needs the puppetlabs-docker module for Docker containers and stacks. Podman uses Quadlet units; Incus, LXC, libvirt and Proxmox use exec with an unless guard.\n'
           '#   puppet apply --noop this.pp        # read it first; StorageForge itself applies through its signed runner, not this']
    hosts = sorted({i['host'] for i in items if i['kind'] != 'skipped'})
    orphan_skipped = [i for i in items if i['kind'] == 'skipped' and i.get('host') not in hosts]
    if orphan_skipped:
        out.append('\n'.join(f'# step {i["step"]} on {i["host"]} ({i["title"]}) has no Puppet counterpart: use the Bash or Terraform export' for i in orphan_skipped))
    for host in hosts:
        body = []
        for i in [x for x in items if x.get('host') == host]:
            if i['kind'] == 'skipped':
                body.append(f'# step {i["step"]} ({i["title"]}) has no counterpart here, and is left out')
            elif i['kind'] == 'container':
                if i.get('runtime') == 'podman':
                    body += _puppet_podman_container(i)
                else:
                    body.append(_resource('docker::run', i['name'], {'image': i['image'], 'ports': [f'{p["ip"]}:{p["external"]}:{p["internal"]}/{p["protocol"]}' for p in i['ports']],
                                                                     'volumes': [f'{v["host_path"]}:{v["container_path"]}{":ro" if v["read_only"] else ""}' for v in i['volumes']],
                                                                     'labels': [f'{k}={v}' for k, v in i['labels'].items()], 'restart': i['restart'],
                                                                     **({'net': i['network']} if i['network'] else {})}))
            elif i['kind'] == 'stack':
                labels = '{"services": {' + ', '.join(f'"{s["service"]}": {{"labels": {json.dumps(i["labels"])}}}' for s in i['services']) + '}}\n'
                body.append(_resource('file', i['dir'], {'ensure': 'directory', 'mode': '0750'}))
                body.append(_resource('file', f'{i["dir"]}/compose.yaml', {'ensure': 'file', 'content': i['compose'] + '\n'}))
                body.append(_resource('file', f'{i["dir"]}/storageforge.yaml', {'ensure': 'file', 'content': labels}))
                if i.get('runtime') == 'podman':
                    body.append(_resource('exec', f'podman-stack {i["name"]}', {
                        'command': f'podman compose -p {i["name"]} -f {i["dir"]}/compose.yaml -f {i["dir"]}/storageforge.yaml up -d',
                        'unless': f'podman ps --filter label=com.docker.compose.project={i["name"]} -q | grep -q .',
                        'path': _PUPPET_PATH,
                    }))
                else:
                    body.append(_resource('docker_compose', i['name'], {'ensure': 'present', 'compose_files': [f'{i["dir"]}/compose.yaml', f'{i["dir"]}/storageforge.yaml']}))
                if i['allow_from']:
                    body.append(f'# only {i["allow_from"]} may reach what stack {i["name"]} publishes: that rule is written by storageforge-fwrules, not here')
            elif i['kind'] == 'docker-daemon':
                body += _puppet_docker_daemon(i)
            elif i['kind'] == 'runtime-install':
                body += _puppet_runtime_install(i)
            elif i['kind'] == 'workload-remove':
                if i['runtime'] == 'docker':
                    body.append(_resource('docker::run', i['name'], {'ensure': 'absent'}))
                elif i['runtime'] == 'podman':
                    body.append(_resource('file', f'/etc/containers/systemd/{i["name"]}.container', {'ensure': 'absent'}))
                    body.append(_resource('service', i['name'], {'ensure': 'stopped', 'enable': False}))
                else:
                    body.append(f'# step workload-remove ({i["runtime"]} {i["name"]}) has no Puppet resource here: use the Bash export')
            elif i['kind'] == 'managed-workload-remove':
                if i['runtime'] == 'docker':
                    body.append(_resource('docker_compose', i['name'], {'ensure': 'absent', 'compose_files': [f'/srv/stacks/{i["name"]}/compose.yaml']}))
                elif i['runtime'] == 'podman':
                    body.append(_resource('exec', f'podman-stack-remove {i["name"]}', {
                        'command': f'podman compose -p {i["name"]} down',
                        'onlyif': f'podman ps -a --filter label=com.docker.compose.project={i["name"]} -q | grep -q .',
                        'path': _PUPPET_PATH,
                    }))
                elif i['runtime'] == 'lxc':
                    body.append(_resource('exec', f'lxc-remove {i["name"]}', {
                        'command': f'lxc-destroy -f -n {i["name"]}', 'onlyif': f'lxc-info -n {i["name"]}', 'path': _PUPPET_PATH,
                    }))
            elif i['kind'] == 'incus':
                args = ' '.join([f'-p {p}' for p in i['profiles']] + ([f'-s {i["pool"]}'] if i['pool'] else []) + ([f'-n {i["network"]}'] if i['network'] else [])
                                + (['--vm'] if i['type'] == 'virtual-machine' else []) + [f'-c {k}={v}' for k, v in i['config'].items()])
                if _templated(i):       # never in the exec: its command is a shell line on the node
                    body.append(f'# {_label(i["params"]["cloudinit"])} is the cloud-init of incus {i["name"]}: the Bash or Terraform export carries it')
                body.append(_resource('exec', f'incus {i["name"]}', {'command': f'incus launch {i["image"]} {i["name"]} {args}', 'unless': f'incus info {i["name"]}',
                                                                     'path': _PUPPET_PATH}))
                for x in i['proxies']:
                    body.append(_resource('exec', f'incus {i["name"]} {x["name"]}', {'command': f'incus config device add {i["name"]} {x["name"]} proxy listen={x["listen"]} connect={x["connect"]}',
                                                                                     'unless': f'incus config device get {i["name"]} {x["name"]} listen',
                                                                                     'path': _PUPPET_PATH}))
            elif i['kind'] == 'lxc':
                body.append(_resource('exec', f'lxc {i["name"]}', {'command': f'lxc-create -n {i["name"]} -t download -- --dist {i["distro"]} --release {i["release"]} --arch {i["arch"]}',
                                                                   'unless': f'lxc-info -n {i["name"]}', 'path': _PUPPET_PATH}))
            elif i['kind'] == 'pve-ct':
                body += _puppet_pve_ct(i)
            elif i['kind'] == 'pve-vm':
                body += _puppet_pve_vm(i)
            elif i['kind'] == 'libvirt-network':
                if i['state'] == 'absent':
                    body.append(_resource('exec', f'libvirt-net-absent {i["name"]}', {
                        'command': f'virsh -c qemu:///system net-destroy {i["name"]} || true; virsh -c qemu:///system net-undefine {i["name"]}',
                        'onlyif': f'virsh -c qemu:///system net-info {i["name"]}', 'path': _PUPPET_PATH}))
                else:
                    xml_path = f'/etc/libvirt/qemu/networks/sf-{i["name"]}.xml'
                    body.append(_resource('file', xml_path, {'ensure': 'file', 'mode': '0640', 'content': _puppet_libvirt_net_xml(i)}))
                    body.append(_resource('exec', f'libvirt-net-define {i["name"]}', {
                        'command': f'virsh -c qemu:///system net-define {xml_path}',
                        'unless': f'virsh -c qemu:///system net-info {i["name"]}', 'path': _PUPPET_PATH}))
                    body.append(_resource('exec', f'libvirt-net-start {i["name"]}', {
                        'command': f'virsh -c qemu:///system net-start {i["name"]}' + (f' && virsh -c qemu:///system net-autostart {i["name"]}' if i['autostart'] else ''),
                        'unless': f'virsh -c qemu:///system net-info {i["name"]} | grep -q "Active:.*yes"',
                        'onlyif': f'virsh -c qemu:///system net-info {i["name"]}', 'path': _PUPPET_PATH}))
            elif i['kind'] == 'libvirt-pool':
                if i['state'] == 'absent':
                    body.append(_resource('exec', f'libvirt-pool-absent {i["name"]}', {
                        'command': f'virsh -c qemu:///system pool-destroy {i["name"]} || true; virsh -c qemu:///system pool-undefine {i["name"]}',
                        'onlyif': f'virsh -c qemu:///system pool-info {i["name"]}', 'path': _PUPPET_PATH}))
                else:
                    extra = ''
                    if i['pool_type'] == 'logical' and i['source']:
                        extra = f' --source-name {i["source"]} --target /dev/{i["source"]}'
                    elif i['pool_type'] == 'zfs' and i['source']:
                        extra = f' --source-name {i["source"]}'
                    elif i['path']:
                        extra = f' --target {i["path"]}'
                    body.append(_resource('exec', f'libvirt-pool {i["name"]}', {
                        'command': f'virsh -c qemu:///system pool-define-as {i["name"]} {i["pool_type"]}{extra} && virsh -c qemu:///system pool-start {i["name"]}'
                                   + (f' && virsh -c qemu:///system pool-autostart {i["name"]}' if i['autostart'] else ''),
                        'unless': f'virsh -c qemu:///system pool-info {i["name"]}', 'path': _PUPPET_PATH}))
            elif i['kind'] == 'vm-create':
                body += _puppet_vm_create(i, conn, lambda u, sid=i['step_id']: hashed(sid, u))
            else:
                net = f'bridge={i["bridge"]}' if i['bridge'] else f'network={i["network"]}'
                disk = (f'--disk path={i["disk"]},bus=virtio --import' if i['kind'] == 'vm'
                        else f'--disk pool={i["pool"]},size={i["disk_gb"]},format=qcow2,bus=virtio' + (f' --cdrom {i["iso"]}' if i['kind'] == 'vm-iso' and i.get('iso') else ''))
                body.append(_resource('exec', f'vm {i["name"]}', {
                    'command': f'virt-install --connect qemu:///system --name {i["name"]} --vcpus {i["vcpus"]} --memory {i["memory_mb"]} {disk} --network {net},model=virtio '
                               '--graphics spice,listen=127.0.0.1 --noautoconsole', 'unless': f'virsh -c qemu:///system dominfo {i["name"]}',
                    'path': _PUPPET_PATH, 'timeout': 1800}))
        out.append(f'node {_pq(host)} {{\n' + '\n'.join(body) + '\n}')      # not indented: a file's content is a string, and must stay as it is
    return '\n\n'.join(out) + '\n'


def render(plan: dict, target: str, conn=None) -> tuple[str, str]:
    """(file name, text)."""
    if target not in TARGETS:
        raise ValueError(f'the target is one of {", ".join(TARGETS)}')
    from .moves import slug
    if target == 'puppet':
        return f'workloads-{slug(plan["name"])}.pp', puppet(plan, conn)
    return f'workloads-{slug(plan["name"])}.tf', terraform(plan, target, conn)
