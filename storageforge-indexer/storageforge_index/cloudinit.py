"""Cloud-init, rendered once in the controller: one renderer, many deliveries (design 2026-11-26-cloud-init-templates, CT-01).

render(template, vm, target) gives the files a VM's first boot reads (user-data, meta-data, network-config and vendor-data) and, for
Proxmox's own options, the qm set words. Each system's step only delivers them. A template of None is Login only, the built-in template
that is what each writer wrote before templates, one flavour per target:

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
    os-network      os-install: this host's network, as network-config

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

MARK = '@@SF:'
TARGETS = ('vm-create', 'os-install', 'pve-native', 'pve-snippet', 'incus', 'xo', 'truenas', 'tf-libvirt')
LOGIN_ONLY = ('vm-create', 'os-install', 'pve-native', 'tf-libvirt')     # the flavours of Login only: what each writer wrote before
FILES = ('user-data', 'meta-data', 'network-config', 'vendor-data')
SLOT = re.compile(r'[a-z0-9-]{1,32}(:[A-Za-z0-9_.-]{1,64})?')
CRYPT_HASH = re.compile(r'\$[0-9a-z]+\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{20,}')
SUDO = 'ALL=(ALL) NOPASSWD:ALL'
AGENT_START = 'systemctl start qemu-guest-agent 2>/dev/null || { rc-update add qemu-guest-agent default; rc-service qemu-guest-agent start; }'


@dataclass
class Rendered:
    files: dict                                     # FILES -> bytes, or None where the target has no such file
    qm: dict | None = None                          # pve-native: {'set': [qm set words], 'sshkeys': the key for --sshkeys, or None}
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


def render(template: dict | None, vm: dict, target: str) -> Rendered:
    """template: a version's body, or None for Login only. vm: the step's checked params. target: one of TARGETS."""
    if target not in TARGETS:
        raise ValueError(f'no cloud-init target {target}')
    if template is not None:
        raise ValueError('only Login only is rendered so far: templates come with CT-03')
    if target not in LOGIN_ONLY:
        raise ValueError(f'{target} has no Login only flavour')
    files = dict.fromkeys(FILES)
    qm = None
    if target in ('vm-create', 'tf-libvirt'):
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
    return Rendered(files=files, qm=qm, slots=found, sha256={k: hashlib.sha256(v).hexdigest() for k, v in files.items() if v is not None})


def word(data: bytes | None) -> str:
    """A rendered file as the one word a step's Bash function takes: base64, or an empty word for no file."""
    return base64.b64encode(data).decode() if data is not None else ''


# ── slots ───────────────────────────────────────────────────────────
def _form_ok(kind: str, value: str) -> bool:
    if kind == 'randhash':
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
# The marker's two at signs are written \x40 here, so that no test that reads an @ in a step's Bash as a placeholder left in finds one.
BASH = r"""
sf_ci_put() { # FILE WORD [UMASK]: the base64 WORD the controller rendered, decoded into FILE under UMASK (077: a 0600 file). Not base64 is a conflict
  [[ $2 =~ ^[A-Za-z0-9+/]*=*$ ]] || { conflict "the cloud-init the controller rendered for this step is not base64: generate the script again"; return 1; }
  ( umask "${3:-077}"; printf '%s' "$2" | base64 -d >"$1" ) 2>/dev/null || { rm -f -- "$1"; conflict "could not decode the cloud-init the controller rendered for this step"; return 1; }
}
sf_ci_randhash() { # a string in the shape of a SHA-512 crypt hash, of random characters from this host: no password matches it
  local rnd; rnd=$(LC_ALL=C tr -dc A-Za-z0-9./ < <(head -c 4000 /dev/urandom))
  ((${#rnd} >= 102)) || return 1
  printf '%s' "\$6\$${rnd:0:16}\$${rnd:16:86}"
}
sf_ci_fill() { # FILE [SLOT=VALUE]...: each slot of FILE filled, by cutting at its marker (never a pattern replace, which reads & in a value). randhash:USER is made here; the others are given. A slot nothing fills, or a value out of its form, is a conflict and FILE is left as it was
  local f=$1 rest='' out='' mark='' val='' v='' found=0 at=$'\x40\x40'; shift
  IFS= read -r -d '' rest <"$f" || :
  while [[ $rest == *"${at}SF:"* ]]; do
    out+=${rest%%"${at}SF:"*}; rest=${rest#*"${at}SF:"}; mark=${rest%%"$at"*}
    if [[ $rest != *"$at"* || ! $mark =~ ^[a-z0-9-]{1,32}(:[A-Za-z0-9_.-]{1,64})?$ ]]; then conflict "a slot in the cloud-init of this step is not closed, or not in its form: nothing was written"; return 1; fi
    rest=${rest#*"$at"}; val=''; found=0
    case $mark in
      randhash:*)
        val=$(sf_ci_randhash) || { conflict "could not read enough from /dev/urandom"; return 1; }
        [[ $val =~ ^\$[0-9a-z]+\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{20,}$ ]] || { conflict "the password hash made for ${mark#*:} is not in its form: nothing was written"; return 1; } ;;
      *)
        for v; do if [[ ${v%%=*} == "$mark" ]]; then val=${v#*=}; found=1; break; fi; done
        ((found)) || { conflict "the cloud-init of this step has a slot this step does not fill ($mark): nothing was written"; return 1; }
        [[ $val != *$'\n'* ]] || { conflict "the value for the slot $mark holds a line break: nothing was written"; return 1; } ;;
    esac
    out+=$val
  done
  printf '%s' "$out$rest" >"$f"
}
"""
