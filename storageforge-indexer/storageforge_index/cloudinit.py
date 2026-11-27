"""Cloud-init, rendered once in the controller: one renderer, many deliveries (design 2026-11-26-cloud-init-templates, CT-01).

render(template, vm, target) gives the files a VM's first boot reads (user-data, meta-data, network-config and vendor-data) and, for
Proxmox's own options, the qm set words. Each system's step only delivers them. A template is a version's body (CT-03): check() reads
one as a save does, fill_values() fills its parameters, cloudinit_extra reads its extra block, and render emits it as #cloud-config and
JSON after StorageForge's login part for the target. A template of None is Login only, the built-in template that is what each writer
wrote before templates, one flavour per target:

    vm-create    the libvirt seed ISO: one unlocked login with a hash of nothing, its key, sudo, Alpine's sudo package and the guest agent
    os-install   the NoCloud folder in the new root: one locked login, and the host's own SSH host keys, data mounts and network
    pve-native   no file: the qm set options Proxmox makes its own seed from
    tf-libvirt   the Terraform and OpenTofu export: vm-create's document

Login only is written by a hand emitter per flavour, in the same pieces and order as the printf lines it replaces (the packages joined
with ',' alone, as their IFS=, join did), and the golden files of test_cloudinit_goldens prove it byte for byte. Every value it writes
passed the plan's field checks, which allow no quote, backslash or line break; the emitter refuses one all the same.

Slots. A value that exists only where the step runs is written as a marker, @@SF:KIND@@ or @@SF:KIND:ARG@@:

    stamp           the instance id's stamp, made on the host
    randhash:USER   a string in the shape of a SHA-512 crypt hash, of random characters: no password matches it
    os-hostkeys     os-install: this host's SSH host keys, read and written on the host, never leaving it
    os-mounts       os-install: this host's data filesystems, as cloud-init mounts
    os-mounts-more  os-install with a template that has mounts: the same filesystems, each after a comma, joining the template's list
    os-network      os-install: this host's network, as network-config
    pwhash:NAME     a template user's password: the sha512-crypt hash of vault secret NAME. An apply hashes it in the controller and sends
                    only the hash (NAME.crypt, secretstore.stream); a script run on its own finds the cleartext vault send-secret left
                    and hashes it on the host with openssl, from the file on its stdin. A cleartext newer than NAME.crypt wins: the
                    hash an apply left stays in /run until reboot, and must not outlive a value sent or rotated after it
    b64:NAME        a template file's contents: vault secret NAME as it is stored (the delivery's newline taken off), in base64

A template names a vault secret, never a value: render lists what its files need in Rendered.secrets as (name, how), which a step hands
to secretstore.plan_secrets through changes.SECRETS_OF. The systems that keep user-data where people who may read the VM read it refuse
a template with a secret (SECRET_REFUSED), and an export leaves those parts out (LEFT_OUT).

The rendered files reach a step's Bash function as base64 words (args_of), whose characters are [A-Za-z0-9+/=]: no template byte is
ever Bash text. BASH is the kit that decodes a word into a 0600 file and fills its slots by cutting at each marker, never with
${x//pat/$val} (bash 5.2's patsub_replacement puts the match in for an & in the value). A generated script carries the kit whole, so
what StorageForge makes on a host keeps working with the controller gone, and nothing on the host calls back.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass, field

from . import names

MARK = '@@SF:'
TARGETS = ('vm-create', 'os-install', 'pve-native', 'pve-snippet', 'incus', 'xo', 'truenas', 'tf-libvirt')
LOGIN_ONLY = ('vm-create', 'os-install', 'pve-native', 'tf-libvirt')     # the flavours of Login only: what each writer wrote before
FILES = ('user-data', 'meta-data', 'network-config', 'vendor-data')
SLOT = re.compile(r'[a-z0-9-]{1,32}(:[A-Za-z0-9_.-]{1,64})?')
CRYPT_HASH = re.compile(r'\$[0-9a-z]+\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{20,}')
SUDO = 'ALL=(ALL) NOPASSWD:ALL'
SUDO_PASSWORD = 'ALL=(ALL) ALL'      # a template user's sudo with the password the vault holds
AGENT_START = 'systemctl start qemu-guest-agent 2>/dev/null || { rc-update add qemu-guest-agent default; rc-service qemu-guest-agent start; }'


@dataclass
class Rendered:
    files: dict                                     # FILES -> bytes, or None where the target has no such file
    qm: dict | None = None                          # pve-native: {'set': [qm set words], 'sshkeys': the key for --sshkeys, or None}, and
                                                    # with a template 'left_out': the fields Proxmox's own options cannot carry
    slots: list = field(default_factory=list)       # the slots the files hold, in order, each once
    secrets: list = field(default_factory=list)     # (vault name, how) for each secret the files need: none in Login only
    notes: list = field(default_factory=list)       # check items for the step's check
    sha256: dict = field(default_factory=dict)      # of each file as rendered, slots and all


def slot(kind: str, arg: str = '') -> str:
    return f'{MARK}{kind}:{arg}@@' if arg else f'{MARK}{kind}@@'


def _word(v) -> str:
    """A value the hand emitter writes inside a JSON string: the field checks let no quote, backslash or control character through."""
    s = '' if v is None else str(v)
    if re.search(r'["\\\x00-\x1f\x7f]', s) or MARK in s:
        raise ValueError(f'{s!r} cannot go into cloud-init as it is: no quote, backslash, line break or {MARK}')
    return s


# ── Login only, a hand emitter per flavour ──────────────────────────
def _vm_create(vm: dict) -> dict:
    """t_vm_create's printf lines before templates (steps_vm.py, 0.6.9), and the Terraform export's since CT-10a."""
    name, user, key = _word(vm.get('name')), _word(vm.get('user') or 'admin'), _word(vm.get('ssh_key'))
    sudo = vm.get('sudo') or 'nopasswd'
    sudoline = f', "sudo": "{SUDO}"' if sudo == 'nopasswd' else ''
    # Alpine cloud images have no sudo: cloud-init installs it on first boot, or the sudo rule is for nothing
    want = (['"sudo"'] if sudo == 'nopasswd' and str(vm.get('image') or '').startswith('alpine') else []) + (['"qemu-guest-agent"'] if vm.get('guest_agent') else [])
    pkgs = f', "packages": [{",".join(want)}]' if want else ''
    if vm.get('guest_agent'):       # systemd starts it when its channel is there, OpenRC once it is added to a runlevel
        pkgs += f', "runcmd": [["sh", "-c", "{AGENT_START}"]]'
    # not a locked account: OpenSSH without PAM (Alpine) refuses a key for one. Its password is a hash of nothing anyone knows
    ud = (f'#cloud-config\n{{"hostname": "{name}", "manage_etc_hosts": true, "ssh_pwauth": false, "disable_root": true, "users": [{{"name": "{user}", '
          f'"lock_passwd": false, "hashed_passwd": "{slot("randhash", user)}", "ssh_authorized_keys": ["{key}"]{sudoline}}}]{pkgs}}}\n')
    return {'user-data': ud.encode(), 'meta-data': f'instance-id: sf-{name}-{slot("stamp")}\nlocal-hostname: {name}\n'.encode(), 'network-config': None}


def _os_install(vm: dict) -> dict:
    """t_os_install's first-boot lines before templates (steps_osinstall.py, 0.6.9): one locked login, and the host's facts as slots."""
    name, user, key = _word(vm.get('name')), _word(vm.get('user')), _word(vm.get('ssh_key'))
    sudo = f', "sudo": "{SUDO}"' if (vm.get('sudo') or 'nopasswd') == 'nopasswd' else ''
    keys = slot('os-hostkeys') if (vm.get('host_keys') or 'same') == 'same' else ''
    mounts = slot('os-mounts') if (vm.get('carry') or 'mount') == 'mount' else ''
    ud = (f'#cloud-config\n{{"hostname": "{name}", "preserve_hostname": false, "growpart": {{"mode": "off"}}, "users": [{{"name": "{user}", "shell": "/bin/bash", '
          f'"lock_passwd": true, "ssh_authorized_keys": ["{key}"]{sudo}}}]{keys}{mounts}}}\n')
    # network dhcp: no network-config, the image asks DHCP on its first card as it would
    net = f'{slot("os-network")}\n'.encode() if (vm.get('network') or 'same') != 'dhcp' else None
    return {'user-data': ud.encode(), 'meta-data': f'instance-id: {name}-{slot("stamp")}\nlocal-hostname: {name}\n'.encode(), 'network-config': net}


# pve-vm's qm set options: Proxmox makes the seed. {storage} and {user} are the step's values, written as $store and $user in its Bash
PVE_NATIVE = (('--ide2', '{storage}:cloudinit'), ('--ciuser', '{user}'), ('--ipconfig0', 'ip=dhcp'), ('--serial0', 'socket'), ('--vga', 'serial0'))
PVE_BASH_VARS = {'storage': 'store', 'user': 'user'}


def _pve_native(vm: dict) -> dict:
    vals = {'storage': _word(vm.get('storage')), 'user': _word(vm.get('user') or 'admin')}
    return {'set': [w.format(**vals) for pair in PVE_NATIVE for w in pair], 'sshkeys': _word(vm.get('ssh_key')) or None}


def pve_native_bash() -> str:
    """The qm set lines of t_pve_vm's cloud image path (pve_vm_make), from PVE_NATIVE: the key goes through a file, as qm wants it."""
    def bash(w):
        if '{' not in w:
            return w
        return '"' + re.sub(r'\{(\w+)\}', lambda m: '$' + PVE_BASH_VARS[m[1]], w) + '"'
    words = ' '.join(bash(w) for pair in PVE_NATIVE for w in pair)
    return (f'    try qm set "$vmid" {words} >/dev/null || return 1\n'
            '    if [[ -n $key ]]; then\n'
            '      keyf=$tmp/key.pub; printf "%s\\n" "$key" >"$keyf"\n'
            '      try qm set "$vmid" --sshkeys "$keyf" >/dev/null || return 1\n'
            '    fi\n')


# ── templates (CT-03) ───────────────────────────────────────────────
# A template is a named, versioned body of plain fields, JSON schema 1. check() reads a body as a save would, and gives it back in its
# canonical form with its warnings, or refuses with TemplateError naming each problem. Parameters are filled by fill_values(), over a
# fixed set of {word} names with re.sub, never str.format, and the filled fields are checked again, since a value comes after the save.
SCHEMA = 1
MAX_BODY = 64 * 1024                # the canonical JSON of a body
MAX_RENDERED = 64 * 1024            # user-data and network-config together: the Ansible export carries them in one argv string
MAX_RENDERED_OS_INSTALL = 56 * 1024     # the same for an OS install, whose Ansible task carries an install function four times vm-create's
SECRET_NAME = names.SECRET         # a vault secret a template names for a password or a file: never its value
PWHASH_NAME_MAX = 58                # a password's hash reaches the host as NAME.crypt, and sf_secrets_in takes names of at most 64
BODY_FIELDS = ('schema', 'note', 'hostname', 'users', 'packages', 'package_update', 'package_upgrade', 'timezone', 'locale', 'ntp_servers',
               'write_files', 'runcmd', 'bootcmd', 'mounts', 'swap', 'growpart', 'network', 'power_state', 'params', 'extra')
LABEL = r'[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
HOSTNAME = re.compile(rf'{LABEL}(\.{LABEL})*')                   # RFC 1123 labels, at most 253 characters in all; never tasks.HOST_RE
USERNAME = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]{0,31}')          # sshcerts.USER_NAME: CHECKS['user'] without its numeric uid
PACKAGE = re.compile(r'[A-Za-z0-9][A-Za-z0-9.+_:-]{0,99}')
TIMEZONE = re.compile(r'[A-Za-z0-9_+/-]{1,64}')
LOCALE = re.compile(r'[A-Za-z0-9_.@-]{1,32}')
PARAM = re.compile(r'[a-z][a-z0-9_]{0,31}')
PARAM_REF = re.compile(r'(?<!\$)\{([a-z][a-z0-9_]{0,31})\}')     # ${word} is a shell variable in a file, never a parameter
IFACE = re.compile(r'[A-Za-z0-9_.*?-]{1,15}|([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}')
MAC = re.compile(r'([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}')
VAULT_KEY = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.:+@-]{0,127}')
SHELLS = ('', '/bin/bash', '/bin/sh')
SUDO_KINDS = ('none', 'nopasswd', 'password')
NETWORKS = ('image', 'dhcp', 'static')
POWER = ('none', 'poweroff', 'reboot')
KINDS = ('text', 'number', 'path', 'label', 'hostname', 'username', 'cidr', 'ip', 'choice')
REFUSED_FILES = ('/etc/shadow', '/etc/gshadow', '/etc/passwd', '/etc/sudoers')
REFUSED_UNDER = ('/root/.ssh', '/var/lib/cloud', '/etc/cloud')
REFUSED_KEYS = re.compile(r'/home/[^/]+/\.ssh/authorized_keys2?')
REFUSED_TEXT = (MARK, '@@ref ')     # the renderer's slot marker, and what wlexport._refs turns into a bare reference
LIMITS = {'users': 16, 'groups': 16, 'ssh_keys': 8, 'packages': 200, 'ntp_servers': 8, 'write_files': 32, 'runcmd': 32, 'bootcmd': 32,
          'mounts': 16, 'interfaces': 4, 'addresses': 8, 'dns': 3, 'search': 6, 'params': 16, 'options': 20, 'words': 64}
NAMES = {'runcmd': 'Commands, first boot', 'bootcmd': 'Commands, every boot'}
# YAML refuses these characters even inside a quoted string, or reads them as a line break and folds it into a space (NEL, LS and PS),
# and json.dumps(ensure_ascii=False) leaves them as they are
YAML_UNPRINTABLE = re.compile(r'[^\x09\x0a\x0d\x20-\x7e\xa0-\u2027\u202a-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]')


class TemplateError(ValueError):
    """A template body or its values are refused. problems holds every reason; the message is the first."""

    def __init__(self, problems: list[str]):
        self.problems = list(problems)
        more = len(self.problems) - 1
        super().__init__(self.problems[0] + (f' (and {more} more)' if more > 0 else ''))


def _checks():
    from . import changes       # here, not at the top: changes imports the steps, and the steps import this module
    return changes


def _host_ok(v: str) -> bool:
    return len(v) <= 253 and bool(HOSTNAME.fullmatch(v))


def _ip(v: str, version: int | None = None) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(v)
    except ValueError:
        return False
    return version is None or a.version == version


def _cidr(v: str) -> bool:
    import ipaddress
    if '/' not in v:
        return False
    try:
        ipaddress.ip_interface(v)
    except ValueError:
        return False
    return True


def _refused_path(p: str) -> bool:
    import posixpath
    n = posixpath.normpath('/' + p.lstrip('/'))
    return (n in REFUSED_FILES or any(n == d or n.startswith(d + '/') for d in REFUSED_UNDER) or bool(REFUSED_KEYS.fullmatch(n)))


def kind_ok(kind: str, value: str, options=()) -> bool:
    """A parameter's value against its kind: only the first check, the filled field is checked again."""
    c = _checks().CHECKS
    if kind == 'choice':
        return value in options
    if kind == 'hostname':
        return _host_ok(value)
    if kind == 'username':
        return bool(USERNAME.fullmatch(value))
    if kind == 'cidr':
        return _cidr(value)
    if kind == 'ip':
        return _ip(value)
    return kind in ('text', 'number', 'path', 'label') and bool(c[kind].fullmatch(value))


class _Check:
    """One read of a body: errors refuse it, warns are said and kept."""

    def __init__(self, filled: bool = False):
        self.errors, self.warns = [], []
        self.filled = filled        # True after fill_values: a {word} left is text, and every fillable field gets its full check
        self.refs = set()           # the {word} names the fillable fields use

    def err(self, msg):
        self.errors.append(msg)

    def text(self, where, v, limit=200, lines=False):
        if not isinstance(v, str):
            self.err(f'{where}: is text')
            return ''
        if '\0' in v or (not lines and ('\n' in v or '\r' in v)):
            self.err(f'{where}: no line break or NUL')
        elif len(v) > limit:
            self.err(f'{where}: at most {limit} characters')
        try:
            v.encode('utf-8')
        except UnicodeEncodeError:
            self.err(f'{where}: is not UTF-8 text')
        return v

    def flag(self, where, v, default):
        if v is None:
            return default
        if not isinstance(v, bool):
            self.err(f'{where}: yes or no')
            return default
        return v

    def items(self, where, v, limit):
        if v is None:
            return []
        if not isinstance(v, list):
            self.err(f'{where}: is a list')
            return []
        if len(v) > limit:
            self.err(f'{where}: at most {limit}')
            return v[:limit]
        return v

    def obj(self, where, v, fields):
        if not isinstance(v, dict):
            self.err(f'{where}: is an object of {", ".join(fields)}')
            return {}
        for k in v:
            if k not in fields:
                self.err(f'{where}: {k} is not one of its fields ({", ".join(fields)})')
        return v

    def fillable(self, where, v, full):
        """A field parameters may fill: its references are noted, and its full check runs once nothing is left to fill."""
        v = self.text(where, v, 4096)
        refs = [] if self.filled else PARAM_REF.findall(v)
        self.refs.update((r, where) for r in refs)
        if refs:
            shape = PARAM_REF.sub('x', v)
            if ('{' in shape or '}' in shape) and full is not None:
                self.err(f'{where}: only {{name}}, {{domain}} and declared parameters may be written in braces')
            return v
        if v and full is not None and not full(v):
            self.err(f'{where}: {v!r} is not {full.__doc__}')
        return v


def _full(doc, fn):
    fn.__doc__ = doc
    return fn


def _hostname_full():
    return _full('a host name (letters, digits and hyphens in labels joined by dots, at most 253 characters)', _host_ok)


def _path_full():
    c = _checks().CHECKS
    return _full('an absolute path on one line', lambda v: bool(c['path'].fullmatch(v)))


def _body(c: _Check, b, vault_keys) -> dict:
    ck = _checks()
    C = ck.CHECKS
    if not isinstance(b, dict):
        c.err('a template is an object of its fields')
        return {}
    for k in b:
        if k not in BODY_FIELDS:
            c.err(f'{k} is not a field of a template')
    if b.get('schema', SCHEMA) != SCHEMA:
        c.err(f'schema {b.get("schema")!r} is not one this StorageForge reads (schema {SCHEMA})')
    out = {'schema': SCHEMA, 'note': c.text('Note', b.get('note') or '', 200)}
    params = _params(c, b.get('params'))
    out['hostname'] = c.fillable('Host name', b.get('hostname') or '{name}', _hostname_full())
    out['users'] = _users(c, b.get('users'), vault_keys)
    pk = []
    for i, p in enumerate(c.items('Packages', b.get('packages'), LIMITS['packages'])):
        if not isinstance(p, str) or not PACKAGE.fullmatch(p):
            c.err(f'Packages: {p!r} is not a package name')
        elif p not in pk:
            pk.append(p)
    out['packages'] = pk
    out['package_update'] = c.flag('Packages, update first', b.get('package_update'), True)
    out['package_upgrade'] = c.flag('Packages, upgrade first', b.get('package_upgrade'), False)
    for f, rx, label in (('timezone', TIMEZONE, 'Time zone'), ('locale', LOCALE, 'Locale')):
        v = c.text(label, b.get(f) or '', 64)
        if v and not rx.fullmatch(v):
            c.err(f'{label}: {v!r} is not a {label.lower()} (such as {"Europe/Berlin" if f == "timezone" else "en_GB.UTF-8"})')
        out[f] = v
    ntp = []
    for v in c.items('NTP servers', b.get('ntp_servers'), LIMITS['ntp_servers']):
        if not isinstance(v, str) or '@' in v or not ck.HOST_RE.fullmatch(v):
            c.err(f'NTP servers: {v!r} is not a host name or address')
        else:
            ntp.append(v)
    out['ntp_servers'] = ntp
    out['write_files'] = _files(c, b.get('write_files'))
    for f in ('runcmd', 'bootcmd'):
        out[f] = _commands(c, f, b.get(f))
    mounts = []
    for i, m in enumerate(c.items('Disks, mounts', b.get('mounts'), LIMITS['mounts']), 1):
        m = c.obj(f'Disks, mount {i}', m, ('device', 'path', 'fs', 'options'))
        mounts.append(_mount(c, i, m))
    out['mounts'] = mounts
    sw = b.get('swap')
    if sw:
        sw = c.obj('Disks, swap', sw, ('size', 'path'))
        size, path = c.text('Disks, swap size', sw.get('size') or '', 20), c.text('Disks, swap path', sw.get('path') or '/swap.img', 4096)
        if not C['size'].fullmatch(size):
            c.err(f'Disks, swap size: {size!r} is not a size (such as 2G)')
        if not C['path'].fullmatch(path) or _refused_path(path):
            c.err(f'Disks, swap path: {path!r} is not a path a swap file can take')
        out['swap'] = {'size': size, 'path': path}
    else:
        out['swap'] = None
    out['growpart'] = c.flag('Disks, grow the root partition', b.get('growpart'), True)
    out['network'] = _network(c, b.get('network'))
    out['power_state'] = _power(c, b.get('power_state'))
    out['params'] = params
    extra = b.get('extra') or ''
    if not isinstance(extra, str):
        c.err('Extra: is text')
        extra = ''
    if extra.strip():
        from . import cloudinit_extra
        try:
            _, warns = cloudinit_extra.load(extra)
            c.warns.extend(warns)
        except ValueError as e:
            c.err(str(e))
    out['extra'] = extra if extra.strip() else ''
    # every {word} a fillable field uses is declared; name and domain always exist
    declared = {p['name'] for p in params}
    for ref, where in sorted(c.refs):
        if ref != 'name' and ref not in declared and ref != 'domain':
            c.err(f'Parameters: {ref} is used in {where} but not declared. Declare {ref} as a parameter?')
    if any(r == 'domain' for r, w in c.refs if w == 'Host name'):
        dom = next((p for p in params if p['name'] == 'domain'), None)
        if not dom or not (dom['default'] or dom['required']):
            c.err(f'Host name: {out["hostname"]} needs domain: declare domain as a parameter with a default, or make it required')
    for where, s in _strings(b):
        if any(m in s for m in REFUSED_TEXT):
            c.err(f'{where}: @@SF: and "@@ref " are StorageForge\'s own markers and cannot be in a template')
    return out


def _strings(v, where='template'):
    """Every string of a body, keys too, with where it is."""
    if isinstance(v, str):
        yield where, v
    elif isinstance(v, dict):
        for k, x in v.items():
            yield where, str(k)
            yield from _strings(x, str(k) if where == 'template' else f'{where} > {k}')
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x, where)


def _params(c, ps) -> list:
    out, seen = [], set()
    for i, p in enumerate(c.items('Parameters', ps, LIMITS['params']), 1):
        p = c.obj(f'Parameters, row {i}', p, ('name', 'label', 'kind', 'options', 'default', 'required'))
        name = p.get('name') or ''
        if not isinstance(name, str) or not PARAM.fullmatch(name):
            c.err(f'Parameters, row {i}: {name!r} is not a parameter name (a-z, digits and _, starting with a letter)')
            continue
        if name == 'name':
            c.err('Parameters: name is the VM\'s name, which every template has: give the parameter another name')
            continue
        if name in seen:
            c.err(f'Parameters: {name} is declared twice')
            continue
        seen.add(name)
        kind = p.get('kind') or 'text'
        if kind not in KINDS:
            c.err(f'Parameters, {name}: kind {kind!r} is not one of {", ".join(KINDS)}')
            kind = 'text'
        opts = []
        if kind == 'choice':
            for o in c.items(f'Parameters, {name}, options', p.get('options'), LIMITS['options']):
                o = c.text(f'Parameters, {name}, options', o, 200)
                if o and o not in opts:
                    opts.append(o)
            if not opts:
                c.err(f'Parameters, {name}: a choice needs its options')
        elif p.get('options'):
            c.err(f'Parameters, {name}: only a choice has options')
        default = c.text(f'Parameters, {name}, default', p.get('default') or '', 4096)
        if default and not kind_ok(kind, default, opts):
            c.err(f'Parameters, {name}: the default {default!r} is not a {kind}')
        out.append({'name': name, 'label': c.text(f'Parameters, {name}, label', p.get('label') or '', 80), 'kind': kind, 'options': opts,
                    'default': default, 'required': c.flag(f'Parameters, {name}, required', p.get('required'), False)})
    return out


def _users(c, us, vault_keys) -> list:
    C = _checks().CHECKS
    out, seen = [], set()
    for i, u in enumerate(c.items('Users', us, LIMITS['users']), 1):
        u = c.obj(f'Users, user {i}', u, ('name', 'gecos', 'shell', 'groups', 'sudo', 'ssh_keys', 'password_secret'))
        name = u.get('name') or ''
        if not isinstance(name, str) or not USERNAME.fullmatch(name):
            c.err(f'Users, user {i}: {name!r} is not a user name (a letter or _, then letters, digits, _ . -, at most 32)')
            continue
        if name in seen:
            c.err(f'Users: {name} is listed twice')
        seen.add(name)
        if name == 'admin':
            c.warns.append('Users: admin is the login account of the VM steps: give this user another name')
        shell = u.get('shell') or ''
        if shell not in SHELLS:
            c.err(f'Users, {name}: the shell is the image\'s own, /bin/bash or /bin/sh')
        groups = []
        for g in c.items(f'Users, {name}, groups', u.get('groups'), LIMITS['groups']):
            if not isinstance(g, str) or not USERNAME.fullmatch(g):
                c.err(f'Users, {name}: {g!r} is not a group name')
            elif g not in groups:
                groups.append(g)
        sudo = u.get('sudo') or 'none'
        if sudo not in SUDO_KINDS:
            c.err(f'Users, {name}: sudo is none, nopasswd or password')
        pw = u.get('password_secret') or ''
        if pw:
            if not isinstance(pw, str) or not SECRET_NAME.fullmatch(pw):
                c.err(f'Users, {name}: {pw!r} is not a vault secret name (a letter or digit, then letters, digits, . _ -, at most 64)')
                pw = ''
            elif len(pw) > PWHASH_NAME_MAX:
                c.err(f'Users, {name}: the vault secret of a password has a name of at most {PWHASH_NAME_MAX} characters, so its hash '
                      'reaches the host beside it as NAME.crypt')
        elif sudo == 'password':
            c.err(f'Users, {name}: sudo with a password needs the user\'s password from the vault')
        keys = []
        for j, k in enumerate(c.items(f'Users, {name}, keys', u.get('ssh_keys'), LIMITS['ssh_keys']), 1):
            if not isinstance(k, dict) or len(k) != 1 or not ({'vault_key', 'pubkey'} & set(k)):
                c.err(f'Users, {name}, key {j}: a vault key by name ({{"vault_key": NAME}}) or a pasted public key ({{"pubkey": ...}})')
                continue
            if 'vault_key' in k:
                v = k['vault_key']
                if not isinstance(v, str) or not VAULT_KEY.fullmatch(v):
                    c.err(f'Users, {name}, key {j}: {v!r} is not a vault key name')
                    continue
                if vault_keys is not None and v not in vault_keys:
                    c.warns.append(f'Users, {name}: vault key {v} is not in the vault: a VM step that uses this template will be refused')
                keys.append({'vault_key': v})
            else:
                v = k['pubkey']
                if not isinstance(v, str) or not C['pubkey'].fullmatch(v):
                    c.err(f'Users, {name}, key {j}: not an SSH public key on one line (ssh-ed25519 AAAA… comment)')
                    continue
                keys.append({'pubkey': v})
        out.append({'name': name, 'gecos': c.text(f'Users, {name}, full name', u.get('gecos') or '', 200), 'shell': shell, 'groups': groups,
                    'sudo': sudo, 'ssh_keys': keys, 'password_secret': pw})
    return out


def _files(c, fs) -> list:
    C = _checks().CHECKS
    out, seen = [], set()
    for i, f in enumerate(c.items('Files', fs, LIMITS['write_files']), 1):
        f = c.obj(f'Files, file {i}', f, ('path', 'owner', 'mode', 'content', 'content_secret', 'append', 'defer'))
        where = f'Files, {f.get("path") or i}'
        path = c.fillable(where, f.get('path') or '', _path_full())
        if not path:
            c.err(f'Files, file {i}: a file needs its path')
        elif not PARAM_REF.search(path) or c.filled:
            if _refused_path(path):
                c.err(f'{where}: StorageForge keeps that file (the accounts, sudo, root\'s and users\' SSH keys, and cloud-init\'s own): '
                      'use the template\'s users instead')
            elif path in seen:
                c.err(f'{where}: is written twice')
            seen.add(path)
        owner = c.text(f'{where}, owner', f.get('owner') or 'root:root', 65)
        parts = owner.split(':')
        if len(parts) != 2 or not all(C['user'].fullmatch(p) for p in parts):
            c.err(f'{where}: the owner is user:group')
        mode = c.text(f'{where}, mode', str(f.get('mode') or '0644'), 5)
        if not C['mode'].fullmatch(mode):
            c.err(f'{where}: the mode is octal, such as 0644')
        else:
            mode = mode.rjust(4, '0')
            if path.startswith('/etc/sudoers.d/') and mode != '0440':
                c.warns.append(f'{where}: mode {mode} lets everyone read a sudo rule; 0440 is what sudo wants')
        secret = f.get('content_secret') or ''
        if secret and (not isinstance(secret, str) or not SECRET_NAME.fullmatch(secret)):
            c.err(f'{where}: {secret!r} is not a vault secret name (a letter or digit, then letters, digits, . _ -, at most 64)')
            secret = ''
        elif secret and f.get('content'):
            c.err(f'{where}: a file holds its text or a vault secret, not both')
        content = f.get('content') or ''
        if not isinstance(content, str):
            c.err(f'{where}: the contents are text')
            content = ''
        elif '\0' in content:
            c.err(f'{where}: the contents hold a NUL character')
        else:
            try:
                if len(content.encode('utf-8')) > 16 * 1024:
                    c.err(f'{where}: the contents are over 16 KiB')
            except UnicodeEncodeError:
                c.err(f'{where}: the contents are not UTF-8 text')
        if not c.filled:
            c.refs.update((r, where) for r in PARAM_REF.findall(content))
        out.append({'path': path, 'owner': owner, 'mode': mode, 'content': content, 'content_secret': secret,
                    'append': c.flag(f'{where}, append', f.get('append'), False), 'defer': c.flag(f'{where}, defer', f.get('defer'), False)})
    return out


def _commands(c, field_, cmds) -> list:
    out = []
    label = NAMES[field_]
    for n, cmd in enumerate(c.items(label, cmds, LIMITS[field_]), 1):
        if isinstance(cmd, str) or (isinstance(cmd, list) and len(cmd) == 1 and isinstance(cmd[0], str) and re.search(r'\s', cmd[0].strip())):
            c.err(f'{label}, line {n}: a command is a list of words, one per box')
            continue
        if not isinstance(cmd, list) or not cmd:
            c.err(f'{label}, line {n}: a command is a list of words')
            continue
        if len(cmd) > LIMITS['words']:
            c.err(f'{label}, line {n}: at most {LIMITS["words"]} words')
            continue
        words = []
        for w in cmd:
            if not isinstance(w, str) or '\0' in w or '\n' in w or '\r' in w or len(w) > 1024:
                c.err(f'{label}, line {n}: each word is text of at most 1024 characters on one line')
                break
            words.append(w)
        else:
            if not words[0]:
                c.err(f'{label}, line {n}: the first word is the program to run')
            else:
                out.append(words)
    return out


def _mount(c, i, m) -> dict:
    ck = _checks()
    C = ck.CHECKS
    where = f'Disks, mount {i}'
    dev = c.fillable(f'{where}, device', m.get('device') or '', _full('a device (UUID=, LABEL=, /dev/..., host:/path or //host/share)',
                                                                       lambda v: bool(C['spec'].fullmatch(v))))
    path = c.fillable(f'{where}, mount point', m.get('path') or '', _path_full())
    fs = c.fillable(f'{where}, filesystem', m.get('fs') or 'auto', _full(f'a filesystem ({", ".join(ck.MOUNT_FS)} or auto)',
                                                                         lambda v: v in ck.MOUNT_FS or v == 'auto'))
    opts = c.fillable(f'{where}, options', m.get('options') or 'defaults,nofail', _full('mount options', lambda v: bool(C['options'].fullmatch(v))))
    if not dev or not path:
        c.err(f'{where}: a mount needs its device and its mount point')
    return {'device': dev, 'path': path, 'fs': fs, 'options': opts}


def _network(c, n) -> dict:
    if not n:
        return {'mode': 'image', 'interfaces': []}
    n = c.obj('Network', n, ('mode', 'interfaces'))
    mode = n.get('mode') or 'image'
    if mode not in NETWORKS:
        c.err('Network: leave it to the image, DHCP, or fixed addresses (image, dhcp, static)')
        return {'mode': 'image', 'interfaces': []}
    if mode != 'static':
        if n.get('interfaces'):
            c.err(f'Network: only fixed addresses list interfaces, not {mode}')
        return {'mode': mode, 'interfaces': []}
    out, seen = [], set()
    cidr = _full('an address with its prefix, such as 10.0.4.21/24', _cidr)
    for i, f in enumerate(c.items('Network', n.get('interfaces'), LIMITS['interfaces']), 1):
        f = c.obj(f'Network, interface {i}', f, ('match', 'addresses', 'gateway4', 'gateway6', 'dns', 'search'))
        match = f.get('match') or ''
        if not isinstance(match, str) or not IFACE.fullmatch(match):
            c.err(f'Network, interface {i}: match a card by name, a name glob such as enp*, or a MAC address')
            match = str(match)
        if match in seen:
            c.err(f'Network: {match} is matched twice')
        seen.add(match)
        where = f'Network > {match}'
        addrs = [c.fillable(where, a, cidr) for a in c.items(f'{where}, addresses', f.get('addresses'), LIMITS['addresses'])]
        if not addrs:
            c.err(f'{where}: fixed addresses need at least one address')
        g4 = c.fillable(f'{where}, IPv4 gateway', f.get('gateway4') or '', _full('an IPv4 address', lambda v: _ip(v, 4)))
        g6 = c.fillable(f'{where}, IPv6 gateway', f.get('gateway6') or '', _full('an IPv6 address', lambda v: _ip(v, 6)))
        dns = [c.fillable(f'{where}, DNS', a, _full('an address', _ip)) for a in c.items(f'{where}, DNS', f.get('dns'), LIMITS['dns'])]
        search = [c.fillable(f'{where}, search', a, _hostname_full()) for a in c.items(f'{where}, search', f.get('search'), LIMITS['search'])]
        out.append({'match': match, 'addresses': addrs, 'gateway4': g4, 'gateway6': g6, 'dns': dns, 'search': search})
    if not out:
        c.err('Network: fixed addresses need at least one interface')
    return {'mode': 'static', 'interfaces': out}


def _power(c, p) -> dict:
    if not p:
        return {'mode': 'none', 'delay': 0, 'message': ''}
    p = c.obj('When done', p, ('mode', 'delay', 'message'))
    mode = p.get('mode') or 'none'
    if mode not in POWER:
        c.err('When done: none, poweroff or reboot')
        mode = 'none'
    delay = p.get('delay') or 0
    if isinstance(delay, bool) or not isinstance(delay, int) or not 0 <= delay <= 1440:
        c.err('When done: the delay is a whole number of minutes, at most 1440')
        delay = 0
    return {'mode': mode, 'delay': delay, 'message': c.text('When done, message', p.get('message') or '', 200)}


def check(body: dict, vault_keys=None) -> tuple[dict, list[str]]:
    """A template body as a save reads it: its canonical form and its warnings, or TemplateError with every problem. vault_keys, when
    given, is the names of the vault's keys: a key the body names that is not there is a warning here and a crit in a VM step."""
    c = _Check()
    out = _body(c, body, vault_keys)
    if not c.errors:
        size = len(canonical(out).encode())
        if size > MAX_BODY:
            c.err(f'the template is {size // 1024} KiB, over {MAX_BODY // 1024} KiB')
    if c.errors:
        raise TemplateError(c.errors)
    return out, c.warns


def canonical(body: dict) -> str:
    """A body's canonical JSON, as a version stores and hashes it: sorted keys, as design_versions.canonical."""
    return json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def fill_values(body: dict, name: str, values: dict | None) -> dict:
    """The checked body with its parameters filled from values (a dict of parameter to text) and their defaults, name the VM's name.
    Every value is checked against its parameter's kind, and then the filled fields get their full checks again, the refused paths and
    the refusal of StorageForge's markers: TemplateError lists each problem. Commands and the extra block are never filled."""
    values = dict(values or {})
    params = {p['name']: p for p in body.get('params') or []}
    errs = []
    if 'name' in values:
        errs.append('Parameters: name is the VM\'s name, not a value to give')
    fills = {'name': str(name or ''), 'domain': ''}
    for k, v in values.items():
        if not isinstance(v, str):
            errs.append(f'Parameters: the value of {k} is text')
            continue
        if any(m in v for m in REFUSED_TEXT):
            errs.append(f'Parameters: the value of {k} holds @@SF: or "@@ref ", StorageForge\'s own markers')
        elif k != 'domain' and k not in params:
            errs.append(f'Parameters: the template does not declare {k}')
        elif k == 'domain' and k not in params and v and not _host_ok(v):
            errs.append(f'Parameters: domain {v!r} is not a domain name')
    for p in params.values():
        v = values.get(p['name'])
        v = p['default'] if v in (None, '') else v
        if not isinstance(v, str):
            continue
        if not v and p['required']:
            errs.append(f'Parameters: {p["name"]} is required and empty')
        elif v and not kind_ok(p['kind'], v, p['options']):
            errs.append(f'Parameters: {p["name"]} {v!r} is not a {"value of its choice" if p["kind"] == "choice" else p["kind"]}')
        fills[p['name']] = v
    if 'domain' not in params and isinstance(values.get('domain'), str):
        fills['domain'] = values['domain']
    if errs:
        raise TemplateError(errs)

    def sub(s: str) -> str:
        return PARAM_REF.sub(lambda m: fills.get(m[1], m[0]), s)

    filled = json.loads(json.dumps(body))
    filled['hostname'] = sub(filled['hostname'])
    for f in filled['write_files']:
        f['path'], f['content'] = sub(f['path']), sub(f['content'])
    for m in filled['mounts']:
        for k in ('device', 'path', 'fs', 'options'):
            m[k] = sub(m[k])
    for i in filled['network']['interfaces']:
        i['addresses'] = [sub(a) for a in i['addresses']]
        i['gateway4'], i['gateway6'] = sub(i['gateway4']), sub(i['gateway6'])
        i['dns'], i['search'] = [sub(a) for a in i['dns']], [sub(a) for a in i['search']]
    c = _Check(filled=True)
    again = _body(c, filled, None)
    if c.errors:
        raise TemplateError(c.errors)
    return again


# ── rendering a template ────────────────────────────────────────────
TEMPLATE_TARGETS = ('vm-create', 'os-install', 'pve-native', 'pve-snippet', 'incus', 'xo', 'truenas', 'tf-libvirt')
LATER: dict = {}      # a target whose templates come with a later item, and that item
MOUNTS_MORE = '\0os-mounts-more'        # where os-install's carried mounts join the template's own: no checked value holds a NUL


def _dump(doc) -> str:
    """JSON, which YAML reads: every string quoted, so YAML 1.1's on, yes and 0644 cannot happen, and no anchor or alias. Non-ASCII
    stays UTF-8 (PyYAML does not join surrogate pairs); the few characters YAML refuses even in a quoted string are escaped."""
    s = json.dumps(doc, indent=2, ensure_ascii=False)
    return YAML_UNPRINTABLE.sub(lambda m: '\\u%04x' % ord(m[0]), s)


def _merge(first: list, more: list) -> list:
    out = []
    for x in first + more:
        if x not in out:
            out.append(x)
    return out


def _user_doc(u: dict, keys: dict, keep: bool = True) -> dict:
    d = {'name': u['name']}
    if u['gecos']:
        d['gecos'] = u['gecos']
    if u['shell']:
        d['shell'] = u['shell']
    if u['groups']:
        d['groups'] = ','.join(u['groups'])
    if u['sudo'] == 'nopasswd':
        d['sudo'] = SUDO
    elif u['sudo'] == 'password':
        d['sudo'] = SUDO_PASSWORD
    # not locked, on every target: OpenSSH without PAM (Alpine) refuses a key for a locked account. Its password is the hash of the vault
    # secret it names, filled on the host from what the deploy released (pwhash), or else a hash of nothing, made on the host
    d['lock_passwd'] = False
    d['hashed_passwd'] = slot('pwhash', u['password_secret']) if u.get('password_secret') and keep else slot('randhash', u['name'])
    ak = []
    for k in u['ssh_keys']:
        if 'pubkey' in k:
            ak.append(k['pubkey'])
        else:
            pub = keys.get(k['vault_key'])
            if not pub:
                raise ValueError(f'the public half of vault key {k["vault_key"]} was not given: the pin of the plan holds it')
            ak.append(_word(pub))
    if ak:
        d['ssh_authorized_keys'] = ak
    return d


def _network_doc(net: dict) -> dict | None:
    if net['mode'] == 'image':
        return None
    if net['mode'] == 'dhcp':       # DHCP on the cards a VM's first card is named after
        return {'version': 2, 'ethernets': {'en': {'match': {'name': 'en*'}, 'dhcp4': True}, 'eth': {'match': {'name': 'eth*'}, 'dhcp4': True}}}
    eth = {}
    for n, i in enumerate(net['interfaces']):
        d = {'match': {'macaddress': i['match'].lower()} if MAC.fullmatch(i['match']) else {'name': i['match']}, 'addresses': i['addresses']}
        if i['gateway4']:
            d['gateway4'] = i['gateway4']
        if i['gateway6']:
            d['gateway6'] = i['gateway6']
        if i['dns'] or i['search']:
            d['nameservers'] = {k: v for k, v in (('addresses', i['dns']), ('search', i['search'])) if v}
        eth[f'if{n}'] = d
    return {'version': 2, 'ethernets': eth}


# the systems that refuse a template naming a vault secret, and why: each keeps user-data where people who may read the VM read it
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
# The Terraform and OpenTofu exports (wlexport.py, CT-10b), each rendered as the step it stands for. An export holds no secret: the parts
# that name one are left out, and a note says so (LEFT_OUT). tf-incus and tf-pve are not TARGETS, so no preview or CLI offers them
EXPORT_TARGETS = {'tf-libvirt': 'vm-create', 'tf-incus': 'incus', 'tf-pve': 'pve-snippet'}
LEFT_OUT = tuple(EXPORT_TARGETS)


def secret_uses(body: dict) -> list[tuple[str, str, str]]:
    """(vault secret, how, what it is) for each secret a checked body names: how 'pwhash' for a user's password, delivered as its hash,
    and 'file' for a file's contents, delivered as itself."""
    out = [(u['password_secret'], 'pwhash', f'the password of {u["name"]}') for u in body.get('users') or [] if u.get('password_secret')]
    return out + [(f['content_secret'], 'file', f'the file {f["path"]}') for f in body.get('write_files') or [] if f.get('content_secret')]


def secrets_refused(body: dict, target: str) -> list[str]:
    """What of a checked body target refuses, as 'the password of deploy is vault secret web-pw': empty where secrets may go."""
    return [f'{what} is vault secret {name}' for name, _, what in secret_uses(body)] if target in SECRET_REFUSED else []


def _render_template(body: dict, vm: dict, target: str) -> tuple[dict, list, list]:
    body, _ = check(body)
    refused = secrets_refused(body, target)
    if refused:
        system, why = SECRET_REFUSED[target]
        raise TemplateError([f'{r}: {system} refuses secrets in a template, since {why}' for r in refused])
    if target in LATER:
        raise ValueError(f'a template on {target} comes with {LATER[target]}')
    t = fill_values(body, vm.get('name'), vm.get('values'))
    from . import cloudinit_extra
    extra, _ = cloudinit_extra.load(t['extra'])
    name = _word(vm.get('name'))
    keys = dict(vm.get('keys') or {})
    notes, crits = [], []
    doc, files = {}, dict.fromkeys(FILES)
    login, pkgs, run = None, [], []
    alpine = str(vm.get('image') or '').startswith('alpine')
    step = EXPORT_TARGETS.get(target, target)
    if step in ('vm-create', 'xo', 'truenas'):     # Xen Orchestra and TrueNAS: vm-create's login, with no guest agent; XO writes its own meta-data
        login, key = _word(vm.get('user') or 'admin'), _word(vm.get('ssh_key'))
        lu = {'name': login, 'lock_passwd': False, 'hashed_passwd': slot('randhash', login), 'ssh_authorized_keys': [key] if key else []}
        if (vm.get('sudo') or 'nopasswd') == 'nopasswd':
            lu['sudo'] = SUDO
        doc = {'hostname': name, 'manage_etc_hosts': True, 'ssh_pwauth': False, 'disable_root': True, 'users': [lu]}
        # Alpine cloud images have no sudo: cloud-init installs it on first boot for any user given sudo, or the rule is for nothing
        if alpine and ('sudo' in lu or any(u['sudo'] != 'none' for u in t['users'])):
            pkgs.append('sudo')
        if vm.get('guest_agent') and step == 'vm-create':
            pkgs.append('qemu-guest-agent')
            run.append(['sh', '-c', AGENT_START])
        if step in ('vm-create', 'truenas'):
            files['meta-data'] = f'instance-id: sf-{name}-{slot("stamp")}\nlocal-hostname: {name}\n'.encode()
    elif step == 'pve-snippet':
        # cicustom user= replaces the user-data Proxmox VE makes, so the snippet holds the login that one gives the step's user (ciuser):
        # the image's default user renamed, with the key, as qemu-server's Cloudinit.pm writes it (CT-13 reads it with qm cloudinit dump)
        login, key = _word(vm.get('user') or 'admin'), _word(vm.get('ssh_key'))
        if not USERNAME.fullmatch(login):
            crits.append(f'Login: {login} is not a user name cloud-init takes (letters, digits, _ . -, starting with a letter or _): give the step another user')
        doc = {'hostname': name, 'manage_etc_hosts': True, 'user': login}
        if login == 'root':
            doc['disable_root'] = False
        if key:
            doc['ssh_authorized_keys'] = [key]
        doc['chpasswd'] = {'expire': False}
        if login != 'root':
            doc['users'] = ['default']
    elif target == 'os-install':
        login, key = _word(vm.get('user')), _word(vm.get('ssh_key'))
        lu = {'name': login, 'shell': '/bin/bash', 'lock_passwd': True, 'ssh_authorized_keys': [key] if key else []}
        if (vm.get('sudo') or 'nopasswd') == 'nopasswd':
            lu['sudo'] = SUDO
        doc = {'hostname': name, 'preserve_hostname': False, 'growpart': {'mode': 'off'}, 'users': [lu]}
        files['meta-data'] = f'instance-id: {name}-{slot("stamp")}\nlocal-hostname: {name}\n'.encode()
    # the template's fields, in the order of the field table, merged into the login part by a fixed rule per key
    host = t['hostname']
    doc['hostname'] = host.split('.')[0]
    if '.' in host:
        doc['fqdn'] = host
    keep = target not in LEFT_OUT
    users = [_user_doc(u, keys, keep) for u in t['users']]
    if login is not None and any(u['name'] == login for u in users):
        crits.append(f'Users: {login} is the login account of this step and a user of the template: give one of them another name')
    if users:
        doc['users'] = doc.get('users', []) + users
    pkgs = _merge(pkgs, t['packages'])
    if pkgs:
        doc['packages'] = pkgs
    doc['package_update'] = t['package_update']
    doc['package_upgrade'] = t['package_upgrade']
    if t['timezone']:
        doc['timezone'] = t['timezone']
    if t['locale']:
        doc['locale'] = t['locale']
    if t['ntp_servers']:
        doc['ntp'] = {'enabled': True, 'servers': t['ntp_servers']}
    if t['write_files']:
        wf = []
        for f in t['write_files']:
            if f['content_secret'] and not keep:
                continue
            d = {'path': f['path'], 'content': f['content'], 'owner': f['owner'], 'permissions': f['mode']}
            if f['content_secret']:     # the stored value, from the file the deploy released, base64 on the host: root's alone in the VM
                d.update(content=slot('b64', f['content_secret']), encoding='b64', permissions='0600')
            if f['append']:
                d['append'] = True
            if f['defer']:
                d['defer'] = True
            wf.append(d)
        if wf:
            doc['write_files'] = wf
    run = _merge(run, t['runcmd'])
    if run:
        doc['runcmd'] = run
    if t['bootcmd']:
        doc['bootcmd'] = t['bootcmd']
    carry = target == 'os-install' and (vm.get('carry') or 'mount') == 'mount'
    if t['mounts']:
        points = [m['path'] for m in t['mounts']]
        if carry:
            for p in points:
                if p in (vm.get('carried_mounts') or ()):
                    crits.append(f'Disks: {p} is a mount point of the template and one this step carries from the host')
        doc['mounts'] = [[m['device'], m['path'], m['fs'], m['options']] for m in t['mounts']] + ([MOUNTS_MORE] if carry else [])
    if t['swap']:
        doc['swap'] = {'filename': t['swap']['path'], 'size': t['swap']['size']}
    if target == 'os-install':
        if t['growpart']:
            notes.append(('note', 'growpart of the template is left off: this system shares its disk'))
    else:
        doc['growpart'] = {'mode': 'auto' if t['growpart'] else 'off'}
    if t['power_state']['mode'] != 'none':
        ps = t['power_state']
        doc['power_state'] = {'mode': ps['mode'], 'delay': f'+{ps["delay"]}' if ps['delay'] else 'now'}
        if ps['message']:
            doc['power_state']['message'] = ps['message']
    doc.update(extra)
    # network-config
    net = _network_doc(t['network'])
    if target == 'os-install':
        osnet = vm.get('network') or 'same'
        if net is not None and osnet != 'dhcp':
            crits.append(f'Network: the template\'s network would replace the one copied from this host (network {osnet}): leave the '
                         'template\'s network to the image, or choose network dhcp')
        elif net is None and osnet != 'dhcp':
            files['network-config'] = f'{slot("os-network")}\n'.encode()
    if net is not None:
        files['network-config'] = (_dump(net) + '\n').encode()
    if crits:
        raise TemplateError(crits)
    text = _dump(doc)
    if carry and t['mounts']:
        text = re.sub(r',\s*"\\u0000os-mounts-more"', slot('os-mounts-more'), text, count=1)
    if target == 'os-install':
        # the host's own facts, read and written on the host as Login only does: its SSH host keys, and its data mounts when the template has none
        tail = (slot('os-hostkeys') if (vm.get('host_keys') or 'same') == 'same' else '') + (slot('os-mounts') if carry and not t['mounts'] else '')
        text = text[:-2] + tail + text[-2:] if tail else text
    files['user-data'] = f'#cloud-config\n{text}\n'.encode()
    size = len(files['user-data']) + len(files['network-config'] or b'')
    cap = MAX_RENDERED_OS_INSTALL if target == 'os-install' else MAX_RENDERED
    if size > cap:
        raise ValueError(f'rendered user-data and network-config are {size // 1024} KiB, over {cap // 1024} KiB'
                         + (' for an OS install, whose Ansible task carries the whole install function in the same argument' if target == 'os-install' else ''))
    secrets_ = []
    for name, how, what in secret_uses(t):
        if not keep:
            notes.append(('note', f"{what} is vault secret {name}: StorageForge's own run " +
                          ('sets it, and this export leaves the account with a password nobody knows' if how == 'pwhash' else 'writes it, and this export leaves the file out')))
        elif (name, how) not in secrets_:
            secrets_.append((name, how))
    return files, notes, secrets_


def _count(n: int, word: str, many: str | None = None) -> str:
    return f'{n} {word if n == 1 else many or word + "s"}'


def _pve_native_template(body: dict, vm: dict) -> tuple[dict, list]:
    """A template through Proxmox VE's own cloud-init options, for a node with no storage that holds snippets: the step's login and its
    key, the first card's first IPv4 and IPv6 address with their gateways, the DNS servers and search domains, and whether to upgrade
    packages. Everything else is left out, and listed in qm['left_out'] and a note, so no field is dropped without a word."""
    body, _ = check(body)
    refused = secrets_refused(body, 'pve-native')
    if refused:
        system, why = SECRET_REFUSED['pve-native']
        raise TemplateError([f'{r}: {system} refuses secrets in a template, since {why}' for r in refused])
    t = fill_values(body, vm.get('name'), vm.get('values'))
    login = _word(vm.get('user') or 'admin')
    if not USERNAME.fullmatch(login):
        raise TemplateError([f'Login: {login} is not a user name cloud-init takes (letters, digits, _ . -, starting with a letter or _): give the step another user'])
    base = _pve_native(vm)
    pairs = list(zip(base['set'][::2], base['set'][1::2]))
    left = []
    if t['users']:
        left.append(f'{_count(len(t["users"]), "more user")} ({_list(u["name"] for u in t["users"])})')
    if t['packages']:
        left.append(f'packages ({_list(t["packages"])})')
    if t['package_update'] and not t['package_upgrade']:
        left.append('updating the package list')
    net, more = t['network'], []
    if net['mode'] == 'static':
        first = net['interfaces'][0]
        v4 = [a for a in first['addresses'] if ':' not in a]
        v6 = [a for a in first['addresses'] if ':' in a]
        ip = ([f'ip={v4[0]}'] if v4 else []) + ([f'gw={first["gateway4"]}'] if first['gateway4'] else []) + \
             ([f'ip6={v6[0]}'] if v6 else []) + ([f'gw6={first["gateway6"]}'] if first['gateway6'] else [])
        pairs = [(o, ','.join(ip) if o == '--ipconfig0' and ip else v) for o, v in pairs]
        extra = v4[1:] + v6[1:]
        if extra:
            more.append(f'{_count(len(extra), "more address", "more addresses")} ({_list(extra)})')
        if len(net['interfaces']) > 1:
            more.append(f'{_count(len(net["interfaces"]) - 1, "more card")} ({_list(i["match"] for i in net["interfaces"][1:])})')
        dns = _merge([], [d for i in net['interfaces'] for d in i['dns']])
        search = _merge([], [d for i in net['interfaces'] for d in i['search']])
        if dns:
            pairs.append(('--nameserver', ' '.join(dns)))
        if search:
            pairs.append(('--searchdomain', ' '.join(search)))
    pairs.append(('--ciupgrade', '1' if t['package_upgrade'] else '0'))
    if t['hostname'] != vm.get('name'):
        left.append(f'host name {t["hostname"]}')
    for key, what in (('write_files', 'file'), ('runcmd', 'first-boot command'), ('bootcmd', 'every-boot command'), ('mounts', 'mount')):
        if t[key]:
            left.append(_count(len(t[key]), what))
    for key, what in (('timezone', 'time zone'), ('locale', 'locale'), ('ntp_servers', 'NTP servers'), ('swap', 'swap')):
        if t[key]:
            left.append(what)
    if not t['growpart']:
        left.append('growpart off')
    if t['power_state']['mode'] != 'none':
        left.append('when done')
    if str(t['extra'] or '').strip():
        left.append('extra')
    left += more
    notes = [('warn', "Proxmox VE's own cloud-init options cannot carry these fields of the template, which are left out: " + ', '.join(left))] if left else []
    return {'set': [w for pair in pairs for w in pair], 'sshkeys': base['sshkeys'], 'left_out': left}, notes


def _list(xs) -> str:
    return ', '.join(xs)


# The options of a template through Proxmox VE's own cloud-init, as the one word t_pve_vm takes: base64 of a line "OPTION VALUE" each.
# Only these options, and values of these characters, are written, and the script checks both again before qm set reads them.
PVE_QM_OPTS = ('--ide2', '--ciuser', '--ipconfig0', '--serial0', '--vga', '--nameserver', '--searchdomain', '--ciupgrade')
PVE_QM_VALUE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.:+/,= -]{0,1023}')


def pve_qm_word(r: Rendered) -> bytes:
    """The qm set options of a pve-native rendering, a line "OPTION VALUE" each. ValueError for an option or a value out of its form."""
    s = r.qm['set']
    lines = []
    for o, v in zip(s[::2], s[1::2]):
        if o not in PVE_QM_OPTS:
            raise ValueError(f'{o} is not an option a template sets through qm set')
        if not PVE_QM_VALUE.fullmatch(v) or v.endswith(' '):
            raise ValueError(f'the value of {o} is not in its form')
        lines.append(f'{o} {v}\n')
    return ''.join(lines).encode()


def render(template: dict | None, vm: dict, target: str) -> Rendered:
    """template: a version's body, or None for Login only. vm: the step's checked params, and for a template its parameter values
    ('values', parameter to text), the public half of each vault key it names ('keys', name to key, from the plan's pin) and, for
    os-install, the mount points the step's reading carries ('carried_mounts'). target: one of TARGETS; a template renders for
    TEMPLATE_TARGETS and the export targets (EXPORT_TARGETS), and the others say which item brings them. ValueError (TemplateError for the template's own problems) refuses."""
    if target not in TARGETS and target not in EXPORT_TARGETS:
        raise ValueError(f'no cloud-init target {target}')
    files, qm, notes, wanted = dict.fromkeys(FILES), None, [], []
    if template is not None and target == 'pve-native':
        qm, notes = _pve_native_template(template, vm)
    elif template is not None:
        files, notes, wanted = _render_template(template, vm, target)
    elif target == 'xo':              # CT-09: vm-create's login document, which Xen Orchestra takes as its cloud config; XO writes the meta-data
        files['user-data'] = _vm_create({**vm, 'guest_agent': False})['user-data']
    elif target == 'truenas':         # CT-09: vm-create's seed, with no guest agent, written on the appliance (steps_truenas.py)
        files.update(_vm_create({**vm, 'guest_agent': False}))
    elif target not in LOGIN_ONLY:
        raise ValueError(f'{target} has no Login only flavour')
    elif target in ('vm-create', 'tf-libvirt'):
        files.update(_vm_create(vm))
    elif target == 'os-install':
        files.update(_os_install(vm))
    else:
        qm = _pve_native(vm)
    found = []
    for data in files.values():
        for m in re.findall(rb'@@SF:([^@]*)@@', data or b''):
            if m.decode() not in found:
                found.append(m.decode())
    return Rendered(files=files, qm=qm, slots=found, secrets=wanted, notes=notes, sha256={k: hashlib.sha256(v).hexdigest() for k, v in files.items() if v is not None})


# ── a VM step's fields (CT-05) ──────────────────────────────────────
# cloudinit: the template, empty for Login only. A save pins it to NAME@VERSION:SHA (cloudinit_store.pin_steps). The name is the store's
# rule, so it never holds the @ or : the pin adds
FIELD_RE = re.compile(r'(?P<name>[A-Za-z0-9][A-Za-z0-9._-]{0,63})(@(?P<version>[1-9]\d{0,5})(:(?P<sha>[0-9a-f]{64}))?)?')
# cloudinit_values: the parameters' values, NAME=VALUE pairs joined by &, each value percent-encoded; at most 20 pairs, 4000 characters
_PAIR = r'[a-z][a-z0-9_]{0,31}=(?:[A-Za-z0-9_.~-]|%[0-9A-Fa-f]{2})*'
VALUES_RE = re.compile(rf'(?=[A-Za-z0-9_.~%=&-]{{1,4000}}\Z){_PAIR}(?:&{_PAIR}){{0,19}}')


def encode_values(values: dict) -> str:
    """A step's parameter values as its cloudinit_values field."""
    from urllib.parse import quote
    return '&'.join(f'{k}={quote(str(v), safe="")}' for k, v in values.items())


def decode_values(text: str | None) -> dict:
    """A step's cloudinit_values field as parameter name -> text. ValueError for a field out of its form, a name given twice, or a value
    that is not UTF-8."""
    from urllib.parse import unquote
    text = str(text or '')
    if not text:
        return {}
    if not VALUES_RE.fullmatch(text):
        raise ValueError('the values of a template are NAME=VALUE pairs joined by &, each value percent-encoded')
    out = {}
    for pair in text.split('&'):
        k, _, v = pair.partition('=')
        if k in out:
            raise ValueError(f'the value of {k} is given twice')
        try:
            out[k] = unquote(v, errors='strict')
        except UnicodeDecodeError:
            raise ValueError(f'the value of {k} is not UTF-8 text') from None
    return out


def word(data: bytes | None) -> str:
    """A rendered file as the one word a step's Bash function takes: base64, or an empty word for no file."""
    return base64.b64encode(data).decode() if data is not None else ''


# ── Incus: the instance config incus init reads on its standard input (CT-07) ──
INCUS_KEYS = (('user-data', 'cloud-init.user-data'), ('network-config', 'cloud-init.network-config'))


def incus_config(r: Rendered) -> bytes:
    """The rendered user-data and network-config of an Incus target as the instance config incus init reads on its standard input:
    the cloud-init.* keys, each a literal block, so each file is there as rendered, its slots as their markers for the host to fill in
    place. A rendered file is JSON after its first line: printable, its line breaks only \\n, no line that ends in a space (_dump), so a
    literal block holds it unchanged; reading it back proves that, or it is refused."""
    lines = ['config:']
    for f, key in INCUS_KEYS:
        data = r.files.get(f)
        if data is None:
            continue
        text = data.decode()
        if not text.endswith('\n') or text.startswith((' ', '\n')):
            raise ValueError(f'the rendered {f} cannot be an Incus config key as it is')
        lines.append(f' {key}: |')      # indented as little as YAML allows: every line of the file takes it, and the word must fit an argv string
        lines += [f'  {line}' for line in text[:-1].split('\n')]
    out = ('\n'.join(lines) + '\n').encode()
    import yaml
    back = yaml.safe_load(out)
    if back != {'config': {key: r.files[f].decode() for f, key in INCUS_KEYS if r.files.get(f) is not None}}:
        raise ValueError('the rendered cloud-init does not read back as it is from an Incus instance config')
    return out


# ── slots ───────────────────────────────────────────────────────────
def _form_ok(kind: str, value: str) -> bool:
    if kind in ('randhash', 'pwhash'):
        return bool(CRYPT_HASH.fullmatch(value))
    if kind == 'b64':
        return bool(re.fullmatch(r'[A-Za-z0-9+/]*=*', value))
    return '\n' not in value and '\0' not in value


def fill(data: bytes, values: dict) -> bytes:
    """data with each slot replaced by values[slot], as BASH's sf_ci_fill does on the host: cut at each marker in turn, so a value is
    never read for markers again. A slot with no value, one not closed, or a value out of its form is refused with ValueError."""
    text, out = data.decode(), []
    while MARK in text:
        head, _, text = text.partition(MARK)
        out.append(head)
        name, closed, rest = text.partition('@@')
        if not closed or not SLOT.fullmatch(name):
            raise ValueError('a cloud-init slot is not closed, or not in its form')
        if name not in values:
            raise ValueError(f'nothing fills the cloud-init slot {name}')
        v = str(values[name])
        if not _form_ok(name.split(':')[0], v):
            raise ValueError(f'the value for the cloud-init slot {name} is not in its form')
        out.append(v)
        text = rest
    out.append(text)
    return ''.join(out).encode()


# The export's hash of nothing: made in the controller, the same for the same plan, step and user (CT-10a)
EXPORT_KEY = 'cloudinit.export_key'
CRYPT = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'


def export_key(conn) -> bytes:
    """The controller's key for the export's hashes of nothing, made the first time it is asked for."""
    conn.execute('INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES (:k, :v, :t, :a) ON CONFLICT (key) DO NOTHING',
                 {'k': EXPORT_KEY, 'v': json.dumps(secrets.token_hex(32)), 't': int(time.time()), 'a': 'system'})
    return bytes.fromhex(json.loads(conn.scalar('SELECT value_json FROM settings WHERE key = :k', {'k': EXPORT_KEY})))


def random_hash() -> str:
    """A hash of nothing made in the controller, once per VM, where no host runs Bash to make it from /dev/urandom (a Xen Orchestra VM):
    $6$, 16 then 86 characters of the crypt alphabet from secrets. No password matches it."""
    c = ''.join(secrets.choice(CRYPT) for _ in range(102))
    return f'$6${c[:16]}${c[16:]}'


def export_randhash(key: bytes, plan_id, step_id: str, user: str) -> str:
    """A string in the shape of a SHA-512 crypt hash ($6$, 16 then 86 characters) that is the hash of no password: the login is not
    locked, so OpenSSH without PAM (Alpine) takes its key, and no password opens it. vm-create makes its own from /dev/urandom on the
    host; an export is made again on every download, and libvirt_cloudinit_disk.user_data is ForceNew, so here it is the same for the
    same plan, step and user: HMAC-SHA512 under the controller's key, mapped to the crypt alphabet (256 is a multiple of 64)."""
    msg = f'{plan_id if plan_id is not None else ""}\0{step_id}\0{user}'.encode()
    raw = b''.join(hmac.new(key, msg + bytes([n]), hashlib.sha512).digest() for n in (0, 1))
    c = ''.join(CRYPT[b & 63] for b in raw[:102])
    return f'$6${c[:16]}${c[16:]}'


# ── the kit a step that delivers rendered files carries ─────────────
# A failure returns 1 with its reason in sf_ci_why and calls no conflict: in an Ansible task conflict exits, so the caller removes
# what its run made first and then reports it.
# The marker's two at signs are written \x40 here, so that no test that reads an @ in a step's Bash as a placeholder left in finds one.
# sf_ci_schema is report mode's look at the rendered files (CT-12's host half), as info lines and never a failure. Each is decoded with
# its slots as markers (report mode holds no secret) into a folder of its own under umask 077, removed on every way out, and its sha256
# said: the preview shows the same sums. Where the host has cloud-init, its schema command (devel schema on older releases) reads each,
# with the slots after -- filled (an os-install's host facts, left empty). That is the hypervisor's cloud-init, not the image's, and may
# be newer or older. incus=WORD is an Incus instance config (incus_config), read as the files of its cloud-init keys.
BASH = r"""
sf_ci_put() { # FILE WORD [UMASK]: the base64 WORD the controller rendered, decoded into FILE under UMASK (077: a 0600 file). Not base64 returns 1 with the reason in sf_ci_why
  [[ $2 =~ ^[A-Za-z0-9+/]*=*$ ]] || { sf_ci_why="the cloud-init the controller rendered for this step is not base64: generate the script again"; return 1; }
  ( umask "${3:-077}"; printf '%s' "$2" | base64 -d >"$1" ) 2>/dev/null || { rm -f -- "$1"; sf_ci_why="could not decode the cloud-init the controller rendered for this step"; return 1; }
}
sf_ci_schema() { # [user-data=WORD] [network-config=WORD] [incus=WORD] [-- SLOT=VALUE...]: report mode only, never a failure
  ( local d a f w v t out rc ver m at=$'\x40\x40' fills='' after=0 dev=''
    IFS=$' \t\n'; umask 077; d=$(mktemp -d) || exit 0; trap 'rm -rf -- "$d"' EXIT
    for a; do
      if ((after)); then fills+=$a$'\n'; continue; fi
      [[ $a == -- ]] && { after=1; continue; }
      f=${a%%=*}; w=${a#*=}; [[ -n $w ]] || continue
      case $f in
        user-data|network-config) sf_ci_put "$d/$f" "$w" || { info "$sf_ci_why"; exit 0; } ;;
        incus) sf_ci_put "$d/i" "$w" || { info "$sf_ci_why"; exit 0; }
          awk -v d="$d" '/^ cloud-init\.(user-data|network-config): \|$/ {o = d "/" substr($1, 12, length($1) - 12); next} /^ ?[^ ]/ {o = ""; next} o != "" {print substr($0, 3) > o}' "$d/i" || exit 0 ;;
      esac
    done
    for f in user-data network-config; do [[ -f $d/$f ]] && v=$(sha256sum "$d/$f") && info "$f: sha256 ${v%% *}, as the controller rendered it, its slots not filled"; done
    command -v cloud-init >/dev/null || { info "this host has no cloud-init to check the files with; the controller checked them"; exit 0; }
    command -v timeout >/dev/null || exit 0
    ver=$(timeout 60 cloud-init --version 2>&1 | awk '{v = $NF} END {print v}')
    [[ $ver =~ ^[0-9][A-Za-z0-9.+~-]{0,40}$ ]] || ver='its version unknown'
    if timeout 60 cloud-init schema --help >"$d/h" 2>&1; then :
    elif timeout 60 cloud-init devel schema --help >"$d/h" 2>&1; then dev=1
    else info "the cloud-init of this host ($ver) has no schema command to check the files with; the controller checked them"; exit 0; fi
    for f in user-data network-config; do
      [[ -f $d/$f ]] || continue
      v=$(<"$d/$f")
      while IFS= read -r a; do # cut at the marker, as sf_ci_fill does
        m="${at}SF:${a%%=*}${at}"; out=''
        while [[ -n $a && $v == *"$m"* ]]; do out+=${v%%"$m"*}${a#*=}; v=${v#*"$m"}; done
        v=$out$v
      done <<<"$fills"
      [[ -n ${v//[[:space:]]/} ]] || { info "$f: this host's own, read when the step runs: not checked here"; continue; }
      printf '%s\n' "$v" >"$d/$f.c"
      if [[ $f == network-config ]] && ! grep -q network-config "$d/h"; then info "$f: the cloud-init of this host ($ver) checks no network-config; the controller parsed it"; continue; fi
      t=''; [[ $f == network-config ]] && t='-t network-config'
      out=$(timeout 60 cloud-init ${dev:+devel} schema $t -c "$d/$f.c" 2>&1); rc=$?
      out=${out//"$d/$f.c"/$f}; out=$(printf '%s' "${out//"$d/"/}" | awk 'NF {gsub(/^[ \t]+|[ \t]+$/, ""); printf "%s%s", (n++ ? "; " : ""), $0}' | cut -c 1-400)
      if ((rc == 0)); then [[ $out == *eprecat* ]] || out=''; info "$f: the cloud-init of this host ($ver) reads it without an error${out:+, and says: $out}"
      else info "$f: the cloud-init of this host ($ver) says: ${out:-nothing, and ends with $rc}. It is this host's cloud-init, not the image's, and may be newer or older: the step goes on"; fi
    done
  ) || :
}
sf_ci_randhash() { # a string in the shape of a SHA-512 crypt hash, of random characters from this host: no password matches it
  local rnd; rnd=$(LC_ALL=C tr -dc A-Za-z0-9./ < <(head -c 4000 /dev/urandom))
  ((${#rnd} >= 102)) || return 1
  printf '%s' "\$6\$${rnd:0:16}\$${rnd:16:86}"
}
sf_ci_fill() { # FILE [SLOT=VALUE]...: each slot of FILE filled, by cutting at its marker (never a pattern replace, which reads & in a value). randhash:USER is made here, pwhash:NAME and b64:NAME are read from the vault secrets in /run/storageforge/secrets; the others are given. A slot nothing fills, or a value out of its form, returns 1 with the reason in sf_ci_why and FILE is left as it was. A missing secret names the step to send it for: sf_ci_step, which the caller may set, or vm-create
  local f=$1 rest='' out='' mark='' val='' v='' found=0 n='' raw='' at=$'\x40\x40' sd=/run/storageforge/secrets; shift
  if ((EUID != 0)); then sd=${SF_SECRET_DIR:-$sd}; fi
  IFS= read -r -d '' rest <"$f" || :
  while [[ $rest == *"${at}SF:"* ]]; do
    out+=${rest%%"${at}SF:"*}; rest=${rest#*"${at}SF:"}; mark=${rest%%"$at"*}
    if [[ $rest != *"$at"* || ! $mark =~ ^[a-z0-9-]{1,32}(:[A-Za-z0-9_.-]{1,64})?$ ]]; then sf_ci_why="a slot in the cloud-init of this step is not closed, or not in its form: nothing was written"; return 1; fi
    rest=${rest#*"$at"}; val=''; found=0
    case $mark in
      randhash:*)
        val=$(sf_ci_randhash) || { sf_ci_why="could not read enough from /dev/urandom"; return 1; }
        [[ $val =~ ^\$[0-9a-z]+\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{20,}$ ]] || { sf_ci_why="the password hash made for ${mark#*:} is not in its form: nothing was written"; return 1; } ;;
      pwhash:*|b64:*) # a vault secret: from the file the deploy released, or vault send-secret wrote. Read by redirection, never on a command line, and never printed
        n=${mark#*:}
        [[ $n =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] || { sf_ci_why="the slot $mark does not name a vault secret: nothing was written"; return 1; }
        if [[ $mark == pwhash:* && -s $sd/$n.crypt && ! ( -s $sd/$n && $sd/$n -nt $sd/$n.crypt ) ]]; then # a hash an apply left, unless vault send-secret or a rotation wrote the cleartext since
          IFS= read -r val <"$sd/$n.crypt" || :
        elif [[ ! -s $sd/$n ]]; then
          sf_ci_why="vault secret $n is not on this host: an apply from StorageForge brings it; to run this script on its own, send it first with vault send-secret $n --host HOST --step ${sf_ci_step:-vm-create}"; return 1
        elif [[ $mark == pwhash:* ]]; then
          command -v openssl >/dev/null || { sf_ci_why="vault secret $n is on this host as itself, as vault send-secret leaves it, and there is no openssl to hash it: install openssl, or apply the plan from StorageForge, which sends only its hash"; return 1; }
          val=$(openssl passwd -6 -stdin <"$sd/$n" 2>/dev/null) || { sf_ci_why="openssl could not hash vault secret $n: nothing was written"; return 1; }
        else
          IFS= read -r -d '' raw <"$sd/$n" || :
          raw=${raw%$'\n'}
          val=$(printf '%s' "$raw" | base64 -w0); raw=''
        fi
        if [[ $mark == pwhash:* ]]; then
          [[ $val =~ ^\$[0-9a-z]+\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{20,}$ ]] || { val=''; sf_ci_why="the password hash of vault secret $n is not in its form: nothing was written"; return 1; }
        else
          [[ $val =~ ^[A-Za-z0-9+/]*=*$ ]] || { val=''; sf_ci_why="vault secret $n could not be put in base64: nothing was written"; return 1; }
        fi ;;
      *)
        for v; do if [[ ${v%%=*} == "$mark" ]]; then val=${v#*=}; found=1; break; fi; done
        ((found)) || { sf_ci_why="the cloud-init of this step has a slot this step does not fill ($mark): nothing was written"; return 1; }
        [[ $val != *$'\n'* ]] || { sf_ci_why="the value for the slot $mark holds a line break: nothing was written"; return 1; } ;;
    esac
    out+=$val
  done
  printf '%s' "$out$rest" >"$f"
}
"""
