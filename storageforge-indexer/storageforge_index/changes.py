"""Staged change plans for filesystems, folders and drives: an ordered list of tasks, like an Ansible playbook.

Tasks are staged in the topology view (or written as JSON), checked against the index in order, and turned into
either a Bash script in the style of storage-setup.sh or a real Ansible playbook. StorageForge never changes a
host itself.

Each task type is described once in TYPES: its fields (which the UI builds its forms from), whether it destroys
data, and how it is checked. The script makes every task idempotent: it looks first and reports ok (already so),
missing (would do) or conflict (blocked), and only --apply acts. Drive tasks (partition, format, adding a device to
a pool) also need --destructive. fstab edits keep a backup and roll back when findmnt --verify rejects them. Nothing
is deleted: "trash" moves things into the host's one .storageforge-trash, on the local drive with the most free space, and a converted folder's original
goes there too.
"""
from __future__ import annotations

import hashlib
import json
import posixpath
import re
import shlex

from . import planstore, pqpolicy, receiving, site
from .db import Conn
from .moves import _fmt, _path, find_host, host_slug, hosts, mount_of, slug, subtree
from .secretstore import NAME as _SECRET_NAME
from .scriptkit import FSTAB_ERRORS, HELPERS, RECEIVE_KIT, REMOTE, SEND_KIT, comments, host_name, one_line
from .tasks import HOST_RE
from .when import now_text

PROFILES = ['single', 'dup', 'raid1', 'raid1c3', 'raid1c4', 'raid10', 'raid5', 'raid6']
BTRFS_ROOM_AWK = '/Device size:/ {size = $NF} /Unallocated:/ {seen = 1; want = size / 10; if (want < 268435456) want = 268435456; if (want > 1073741824) want = 1073741824; if ($NF + 0 >= want) n++} END {print seen ? n + 0 : -1}'    # how many devices have room for a new chunk (10% of the device, 256 MiB to 1 GiB)
MIN_DEVICES = {'single': 1, 'dup': 1, 'raid1': 2, 'raid1c3': 3, 'raid1c4': 4, 'raid10': 4, 'raid5': 2, 'raid6': 3}
MKFS = ['ext4', 'xfs', 'btrfs', 'vfat', 'exfat']
MOUNT_FS = ['btrfs', 'ext4', 'xfs', 'vfat', 'exfat', 'ntfs3', 'f2fs', 'nfs4', 'nfs', 'cifs', 'zfs', 'none']
LABEL_MAX = {'ext2': 16, 'ext3': 16, 'ext4': 16, 'xfs': 12, 'btrfs': 255, 'vfat': 11, 'exfat': 15}
OS_MOUNTS = ('/', '/boot', '/boot/efi', '/boot/firmware', '/efi', '/usr', '/var')     # /boot/firmware: a Raspberry Pi's boot partition
ZPOOL_LEVELS = ['stripe', 'mirror', 'raidz1', 'raidz2', 'raidz3']
ZPOOL_MIN = {'stripe': 1, 'mirror': 2, 'raidz1': 2, 'raidz2': 3, 'raidz3': 4}      # parity + 1, as zpool create takes: a raidz2 of 3 is allowed


def F(name, kind, label, **kw):
    return {'name': name, 'kind': kind, 'label': label, **kw}


# Step types registered from other modules (steps_infra.py), so changes.py does not have to grow with every new kind of step.
EXTRA: dict[str, dict] = {}
EXTRA_BASH: list[str] = []
VALIDATE: dict = {}    # step type -> (params, where) raising ValueError: a rule across fields (docker-daemon: at least one setting), kept apart from TYPES, which is served as JSON
LONG_RUN: dict = {}    # step type -> (params) true when one run of it may take hours (a data move, a disk import): the deploy gives the plan receiving.LONG_RUN, not the default 1800 s
PREPARE: list = []     # (conn, body) -> body, before a plan is checked or saved: steps_vm.py fills a VM step from its spec
# Steps (and fields of a step) that only one part of the controller saves, with why: save_plan refuses them from anywhere else
# (the Changes page, the CLI, an edit of the saved plan). steps_lockdown.py: a lockdown step, and the sfnet-rules step's lockports,
# come only from lockdown.plan, behind security.manage, a fresh second factor, the preconditions and the audit log.
ORIGIN_ONLY: dict = {}      # type -> (origin, why)
ORIGIN_FIELDS: dict = {}    # (type, field) -> (origin, why): refused when the field is set
DEPLOY_CHECKS: list = []  # (conn, plan, mode): raise ValueError to refuse a deploy, checked on the server at deploy time (steps_lockdown.py)
PLAN_CHECKS: list = []  # (conn, plan) -> [(task number, level, text)]: what only the plan's tasks taken together show (steps_lockdown.py: a batch's order rules)
# step type -> (db, conn, plan, task, mode, actor, out) -> exit code: a step StorageForge carries out itself, in the controller, not in a host's
# script (steps_xo.py: a VM made through Xen Orchestra's API). Its task's host names the platform connection (api:NAME). The plan's script
# and playbook carry no line for it, and its deploy runs it as an item of its own (deploy.run_in_controller), in plan order
CONTROLLER: dict = {}
MAKES_SECRET: dict = {}  # step type -> (task) -> [secret names]: what a step writes into the host's secrets folder itself (edge-controller: the token of a node on its own host), which the vault then does not deliver for later steps on that host
SECRETS_OF: dict = {}  # step type -> (conn, task) -> [(vault secret, how)]: the secrets a step needs beyond its secret fields (a cloud-init template's password, how 'pwhash', or file, how 'file'), for secretstore.plan_secrets


def prepare(conn, body: dict) -> dict:
    for fn in PREPARE:
        body = fn(conn, body)
    return body


def register(kind: str, spec: dict, args: tuple, title_of, check_of, ansible_of, args_of=None):
    """A new step type: its fields, what reaches its t_<kind> Bash function, its title, its check against the index, its Ansible.
    args_of(conn, task) -> more words for the Bash function, worked out from the index when the script is written; a step
    with it gets ansible_of(task, conn)."""
    TYPES[kind] = spec
    ARGS[kind] = args
    EXTRA[kind] = {'title': title_of, 'check': check_of, 'ansible': ansible_of, 'args_of': args_of}


PATH, TARGET = F('path', 'path', 'Path', required=True), F('target', 'path', 'Mount point', required=True)
OWNER, GROUP, MODE = F('owner', 'user', 'Owner'), F('group', 'user', 'Group'), F('mode', 'mode', 'Mode', placeholder='0755')
CONFIRM = F('confirm', 'confirm', 'Type the device again to confirm', required=True)
DEVICES = F('devices', 'devices', 'Devices', required=True, placeholder='/dev/sdb /dev/sdc')
CONFIRM_ALL = F('confirm', 'confirm', 'Type the devices again to confirm', required=True)
TO_HOST = F('dest_host', 'host', 'To host', placeholder='this host, or an enrolled host such as nas-02')
# added=True: a field newer than plans already saved and deployed. Left empty it does not count towards the plan's hash.
MKFS_FIELD = F('mkfs', 'mkfs', 'Format options', added=True, placeholder='reserved=1,bytes_per_inode=16384')
TYPES = {
    'dir': {'group': 'Files and folders', 'label': 'Create folder', 'fields': [PATH, OWNER, GROUP, MODE]},
    'rename': {'group': 'Files and folders', 'label': 'Rename or move', 'fields': [
        F('path', 'path', 'From', required=True), F('dest', 'path', 'To', required=True)],
        'help': 'Within one filesystem, where it is an instant rename. Use Moves to copy to another disk.'},
    'trash': {'group': 'Files and folders', 'label': 'Move to trash', 'fields': [PATH],
              'help': 'Moved to the one trash of its host, .storageforge-trash/<date>/<its whole path> on the local drive with the most free space. From another drive it is copied there first. Nothing is deleted.'},
    'symlink': {'group': 'Files and folders', 'label': 'Create symlink', 'fields': [
        F('path', 'path', 'Link', required=True), F('target', 'path', 'Points to', required=True)]},
    'perms': {'group': 'Files and folders', 'label': 'Owner and permissions', 'fields': [
        PATH, OWNER, GROUP, MODE, F('recursive', 'bool', 'Owner and group for everything inside too')]},
    'subvolume': {'group': 'btrfs', 'label': 'Create subvolume', 'fields': [
        PATH, F('nocow', 'bool', 'No copy-on-write (VM images, databases)')]},
    'snapshot': {'group': 'btrfs', 'label': 'Snapshot a subvolume', 'fields': [
        F('source', 'path', 'Subvolume', required=True), F('dest', 'path', 'Snapshot at', required=True),
        F('readonly', 'bool', 'Read-only', default=True)]},
    'to-subvolume': {'group': 'btrfs', 'label': 'Turn a folder into a subvolume', 'fields': [PATH],
                     'help': 'Copies with reflinks (instant, no extra space), swaps it in, and trashes the original folder.'},
    'btrfs-add': {'group': 'btrfs', 'label': 'Add a device to a pool', 'destructive': True, 'fields': [
        F('device', 'device', 'New device', required=True), F('target', 'path', 'Pool mounted at', required=True),
        F('wipe', 'bool', 'It has a filesystem: overwrite it'), CONFIRM]},
    'btrfs-balance': {'group': 'btrfs', 'label': 'Convert profile (balance)', 'fields': [
        F('target', 'path', 'Pool mounted at', required=True), F('data', 'choice', 'Data', options=PROFILES, required=True),
        F('metadata', 'choice', 'Metadata', options=PROFILES, required=True)]},
    'scrub': {'group': 'btrfs', 'label': 'Scrub (verify checksums)', 'fields': [F('target', 'path', 'Mounted at', required=True)]},
    'btrfs-reclaim': {'group': 'btrfs', 'label': 'Reclaim free space (balance)', 'fields': [
        F('target', 'path', 'Mounted at', required=True), F('dusage', 'number', 'Data chunks fuller than this stay (%)', placeholder='50'),
        F('musage', 'number', 'Metadata chunks fuller than this stay (%)', placeholder='30')],
        'help': 'Packs half-empty chunks together and hands the space back, for when writes fail with "no space" while df shows room.'},
    'btrfs-replace': {'group': 'btrfs', 'label': 'Replace a device', 'destructive': True, 'fields': [
        F('target', 'path', 'Pool mounted at', required=True), F('old', 'btrfs-device', 'Old device, or its id if it is gone', required=True, placeholder='/dev/sdb or 2'),
        F('device', 'device', 'New device', required=True), F('wipe', 'bool', 'It has a filesystem: overwrite it'), CONFIRM],
        'help': 'Copies onto the new device in the background while the pool stays in use. Grow it afterwards if the new device is larger.'},
    'btrfs-remove': {'group': 'btrfs', 'label': 'Remove a device from a pool', 'destructive': True, 'fields': [
        F('target', 'path', 'Pool mounted at', required=True), F('device', 'btrfs-device', 'Device, its id, or "missing"', required=True, placeholder='/dev/sdb'),
        F('confirm', 'confirm', 'Type it again to confirm', required=True)],
        'help': 'Moves its data onto the other devices first, which can take hours, and stops if they have no room.'},
    'btrfs-resize': {'group': 'btrfs', 'label': 'Grow to fill a device', 'fields': [
        F('target', 'path', 'Mounted at', required=True), F('devid', 'number', 'Device id', placeholder='1')],
        'help': 'For a larger disk or partition under the filesystem. Device ids: btrfs filesystem show.'},
    'subvolume-restore': {'group': 'btrfs', 'label': 'Restore a subvolume from a snapshot', 'fields': [
        F('source', 'path', 'Snapshot', required=True), F('path', 'path', 'Subvolume to restore', required=True)],
        'help': 'Swaps in a writable copy of the snapshot and keeps the current subvolume beside it as <name>.before-restore-<time>. '
                'A subvolume that is itself a mount point has to be restored by its path under the top level (subvolid=5).'},
    'btrfs-quota': {'group': 'btrfs', 'label': 'Measure snapshot space (quotas)', 'fields': [F('target', 'path', 'Mounted at', required=True)],
                    'help': 'Lets scans show how much only the snapshots hold. It costs some speed on busy filesystems and with many snapshots.'},
    'btrfs-send': {'group': 'btrfs', 'label': 'Send a snapshot to another host', 'fields': [
        F('source', 'path', 'Read-only snapshot', required=True), F('parent', 'path', 'Earlier snapshot (sends only the changes)'),
        TO_HOST, F('dest', 'path', 'Into folder there', required=True)],
        'help': 'btrfs send piped to btrfs receive. The earlier snapshot must exist on both sides. Another host must be enrolled for deploys: each side is a signed run, and no root key is needed between them.'},
    'zfs-pool': {'group': 'ZFS', 'label': 'Create a pool', 'destructive': True, 'fields': [
        F('pool', 'name', 'Pool name', required=True), F('level', 'choice', 'Layout', options=ZPOOL_LEVELS, required=True),
        DEVICES, F('mountpoint', 'path', 'Mount at'), F('wipe', 'bool', 'They have a filesystem: overwrite it'), CONFIRM_ALL,
        F('ashift', 'choice', 'Sector size (ashift, 12 if empty)', options=['', '9', '12', '13', '14'], added=True),
        F('pool_props', 'options', 'Pool properties', added=True, placeholder='autotrim=on,autoexpand=on'),
        F('fs_props', 'options', 'Properties of its datasets', added=True, placeholder='compression=zstd,atime=off,xattr=sa')],
        'help': 'Prefer stable names from /dev/disk/by-id: sdX names can change at boot.'},
    'zfs-dataset': {'group': 'ZFS', 'label': 'Create a dataset', 'fields': [
        F('dataset', 'dataset', 'Dataset', required=True, placeholder='tank/media'), F('mountpoint', 'path', 'Mount at'),
        F('options', 'options', 'Properties', placeholder='compression=zstd,recordsize=1M,quota=500G')],
        'help': 'Properties on a dataset that already exists are set to these values.'},
    'zfs-snapshot': {'group': 'ZFS', 'label': 'Snapshot a dataset', 'fields': [
        F('dataset', 'dataset', 'Dataset', required=True), F('name', 'name', 'Snapshot name', required=True),
        F('recursive', 'bool', 'With child datasets')]},
    'zfs-send': {'group': 'ZFS', 'label': 'Send a snapshot to another host', 'fields': [
        F('dataset', 'dataset', 'Dataset', required=True), F('name', 'name', 'Snapshot name', required=True),
        F('base', 'name', 'Earlier snapshot (sends only the changes)'), TO_HOST,
        F('dest', 'dataset', 'Into dataset there', required=True, placeholder='backup/media'),
        F('recursive', 'bool', 'With child datasets'), F('raw', 'bool', 'Raw (an encrypted dataset stays encrypted, without its key)')],
        'help': 'zfs send piped to zfs receive -u. It never overwrites: without an earlier snapshot the dataset there must not exist yet. Another host must be enrolled for deploys: each side is a signed run, and no root key is needed between them.'},
    'zfs-scrub': {'group': 'ZFS', 'label': 'Scrub a pool', 'fields': [F('pool', 'name', 'Pool name', required=True)]},
    'zpool-online': {'group': 'ZFS', 'label': 'Bring a ZFS vdev online or offline', 'fields': [
        F('pool', 'name', 'Pool name', required=True),
        F('device', 'device', 'Device', required=True, placeholder='/dev/disk/by-id/…'),
        F('state', 'choice', 'State', options=['online', 'offline'], default='online')]},
    'lvm-vg': {'group': 'LVM', 'label': 'Create a volume group', 'destructive': True, 'fields': [
        F('vg', 'name', 'Volume group', required=True), DEVICES, F('wipe', 'bool', 'They have a filesystem: overwrite it'), CONFIRM_ALL]},
    'lvm-vg-extend': {'group': 'LVM', 'label': 'Add a device to a volume group', 'destructive': True, 'fields': [
        F('vg', 'name', 'Volume group', required=True), F('device', 'device', 'New device', required=True),
        F('wipe', 'bool', 'It has a filesystem: overwrite it'), CONFIRM]},
    'lvm-lv': {'group': 'LVM', 'label': 'Create a logical volume', 'fields': [
        F('vg', 'name', 'Volume group', required=True), F('lv', 'name', 'Name', required=True),
        F('size', 'size', 'Size', required=True, placeholder='100G'), F('fstype', 'choice', 'Then format as', options=[''] + MKFS),
        F('label', 'label', 'Label')]},
    'lvm-extend': {'group': 'LVM', 'label': 'Grow a logical volume', 'fields': [
        F('vg', 'name', 'Volume group', required=True), F('lv', 'name', 'Name', required=True),
        F('size', 'size', 'New total size', required=True, placeholder='200G')],
        'help': 'Grows the volume and the filesystem on it to this total. It never shrinks.'},
    'lvm-snapshot': {'group': 'LVM', 'label': 'Snapshot a logical volume', 'fields': [
        F('vg', 'name', 'Volume group', required=True), F('lv', 'name', 'Volume', required=True), F('name', 'name', 'Snapshot name', required=True),
        F('size', 'size', 'Space for changes (empty for a thin volume)', placeholder='10G')],
        'help': 'A classic snapshot stops working if its space fills up, so size it for the changes you expect while you keep it.'},
    'mount': {'group': 'Mounts', 'label': 'Add a mount', 'fields': [
        F('source', 'spec', 'Source', required=True, placeholder='UUID=…, LABEL=…, server:/path or //server/share'),
        F('subvol', 'text', 'btrfs subvolume', placeholder='@Media'), TARGET,
        F('fstype', 'choice', 'Filesystem', options=MOUNT_FS, required=True),
        F('options', 'options', 'Options', placeholder='defaults,noatime,nofail'),
        F('fsck_pass', 'choice', 'Check at boot (fsck pass, none if empty)', options=['', '1', '2'], added=True)]},
    'mount-options': {'group': 'Mounts', 'label': 'Change mount options', 'fields': [
        TARGET, F('options', 'options', 'New options', required=True, placeholder='noatime,compress=zstd:3,nofail')]},
    'unmount': {'group': 'Mounts', 'label': 'Unmount', 'fields': [TARGET],
                'help': 'Unmounts it and comments out its fstab line. The folder and the data stay.'},
    'partition': {'group': 'Drives', 'label': 'Partition a disk', 'destructive': True, 'fields': [
        F('disk', 'device', 'Disk', required=True), F('fstype', 'choice', 'Then format as', options=[''] + MKFS),
        F('label', 'label', 'Label'), F('wipe', 'bool', 'It has partitions: replace them'), CONFIRM,
        F('table', 'choice', 'Partition table (GPT if empty)', options=['', 'gpt', 'msdos'], added=True),
        F('flag', 'choice', 'Partition flag', options=['', 'esp', 'lvm', 'raid', 'swap'], added=True), MKFS_FIELD,
        F('secure_wipe', 'choice', 'Secure wipe before partitioning', options=['', 'zero', 'random', 'random-zero', 'discard'], added=True)],
        'help': 'A new partition table with one partition spanning the disk.'},
    'partition-add': {'group': 'Drives', 'label': 'Add a partition', 'destructive': True, 'fields': [
        F('disk', 'device', 'Disk', required=True), F('name', 'label', 'Partition name', required=True),
        F('size', 'size', 'Size (the rest of the disk if empty)', placeholder='100G'),
        F('fstype', 'choice', 'Then format as', options=[''] + MKFS), F('label', 'label', 'Filesystem label'),
        F('flag', 'choice', 'Partition flag', options=['', 'esp', 'lvm', 'raid', 'swap']), MKFS_FIELD, CONFIRM],
        'help': 'After the last partition on a GPT disk, or on an empty disk. Existing partitions stay. The name is how a rerun knows it is done.'},
    'drive-tune': {'group': 'Drives', 'label': 'Tune a drive', 'fields': [
        F('device', 'device', 'Disk', required=True),
        F('scheduler', 'choice', 'I/O scheduler', options=['', 'none', 'mq-deadline', 'bfq', 'kyber']),
        F('read_ahead', 'number', 'Read-ahead (KiB)', placeholder='4096'),
        F('spindown', 'choice', 'Spin down when idle (minutes)', options=['', 'off', '10', '20', '30', '60', '120']),
        F('write_cache', 'choice', 'Write cache', options=['', 'on', 'off'])],
        'help': 'Writes a udev rule matched on the serial number, so it follows the drive if its name changes, and applies it now. Empty fields are left as they are.'},
    'format': {'group': 'Drives', 'label': 'Format', 'destructive': True, 'fields': [
        F('device', 'device', 'Device', required=True), F('fstype', 'choice', 'Filesystem', options=MKFS, required=True),
        F('label', 'label', 'Label'), F('wipe', 'bool', 'It has a filesystem: destroy it'), CONFIRM, MKFS_FIELD,
        F('secure_wipe', 'choice', 'Secure wipe before formatting', options=['', 'zero', 'random', 'random-zero', 'discard'], added=True)]},
    'label': {'group': 'Drives', 'label': 'Set filesystem label', 'fields': [
        F('target', 'path', 'Mount point or device', required=True), F('label', 'label', 'Label', required=True)]},
}
CHECKS = {
    'path': re.compile(r'/[^\0\n]*'), 'device': re.compile(r'/dev/[A-Za-z0-9/_.:+-]+'),
    'user': re.compile(r'[A-Za-z_][A-Za-z0-9_.-]{0,31}|\d{1,10}'), 'mode': re.compile(r'0?[0-7]{3,4}'),
    'options': re.compile(r'[A-Za-z0-9_=,.:/@+-]{0,400}'), 'label': re.compile(r'[A-Za-z0-9_.-]{0,64}'),
    'text': re.compile(r'[^\0\n]{0,200}'), 'host': HOST_RE,
    'devices': re.compile(r'/dev/[A-Za-z0-9/_.:+-]+( +/dev/[A-Za-z0-9/_.:+-]+){0,63}'),
    'vmid': re.compile(r'[1-9]\d{2,8}'),    # a Proxmox VMID: 100 to 999999999
    'name': re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.:+-]{0,127}'), 'unit': re.compile(r'[A-Za-z0-9:_.@-]{1,200}\.(service|mount|automount)'), 'dataset': re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,199}'),
    'secret': _SECRET_NAME,     # a vault secret's name
    'zfs-snapshot': re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,199}@[A-Za-z0-9_][A-Za-z0-9_.:+-]{0,127}'),
    'btrfs-device': re.compile(r'/dev/[A-Za-z0-9/_.:+-]+|\d{1,5}|missing'), 'size': re.compile(r'\d{1,12}(\.\d{1,3})?[KMGTP]'), 'number': re.compile(r'\d{1,7}'),
    'mkfs': re.compile(r'[a-z_]+=[A-Za-z0-9_.+:-]+(,[a-z_]+=[A-Za-z0-9_.+:-]+)*'),
    'spec': re.compile(r'(UUID|LABEL|PARTUUID|PARTLABEL)=[A-Za-z0-9_.-]+|/dev/[A-Za-z0-9/_.:+-]+|[A-Za-z0-9_.-]+:/[^\0\n ]*|//[^\0\n /]+/[^\0\n ]+'),
}


def _one_of(*allowed):
    return lambda v: v in allowed


def _between(lo, hi):
    return lambda v: v.isdigit() and lo <= int(v) <= hi


ON_OFF, SIZE_WORD = _one_of('0', '1'), re.compile(r'\d{1,9}[kmgKMG]?')
# fs -> option -> (test of the value, how it reaches mkfs). A flag is repeated per option; "-E" and "-O" style lists
# are joined by mkfs_args. Nothing else reaches the mkfs command line.
MKFS_OPTIONS = {
    'ext4': {'reserved': (_between(0, 50), '-m {}'), 'bytes_per_inode': (_between(1024, 67108864), '-i {}'),
             'inode_size': (_one_of('128', '256', '512', '1024'), '-I {}'), 'block_size': (_one_of('1024', '2048', '4096'), '-b {}'),
             'stride': (_between(1, 65535), '-E stride={}'), 'stripe_width': (_between(1, 65535), '-E stripe_width={}'),
             'lazy_init': (ON_OFF, '-E lazy_itable_init={}')},
    'xfs': {'reflink': (ON_OFF, '-m reflink={}'), 'crc': (ON_OFF, '-m crc={}'), 'block_size': (_one_of('1024', '2048', '4096'), '-b size={}'),
            'inode_size': (_one_of('256', '512', '1024', '2048'), '-i size={}'), 'su': (SIZE_WORD.fullmatch, '-d su={}'),
            'sw': (_between(1, 4096), '-d sw={}'), 'agcount': (_between(1, 65536), '-d agcount={}')},
    'btrfs': {'data': (_one_of(*PROFILES), '-d {}'), 'metadata': (_one_of(*PROFILES), '-m {}'),
              'checksum': (_one_of('crc32c', 'xxhash', 'sha256', 'blake2'), '--csum {}'),
              'nodesize': (_one_of('4096', '8192', '16384', '32768', '65536'), '-n {}')},
    'vfat': {'fat': (_one_of('12', '16', '32'), '-F {}'), 'cluster': (_one_of('1', '2', '4', '8', '16', '32', '64', '128'), '-s {}')},
    'exfat': {'cluster': (SIZE_WORD.fullmatch, '-c {}')},
}


def mkfs_args(fstype: str, opts: str) -> str:
    """The extra words for mkfs.<fstype>, or ValueError naming the option it will not take. Words hold no spaces of
    their own, so the script can split the result."""
    known, plain, lists = MKFS_OPTIONS.get(fstype, {}), [], {}
    for item in filter(None, (opts or '').split(',')):
        key, _, val = item.partition('=')
        if key not in known:
            raise ValueError(f'{key} is not a format option for {fstype or "no filesystem"}'
                             + (f' (it takes {", ".join(known)})' if known else ''))
        test, form = known[key]
        if not test(val):
            raise ValueError(f'{val!r} is not a value for {key}')
        flag, _, word = form.format(val).partition(' ')
        if flag in ('-E', '-m', '-d') and '=' in word:
            lists.setdefault(flag, []).append(word)
        else:
            plain += [flag, word]
    for flag, words in lists.items():
        plain += [flag, ','.join(words)]
    return ' '.join(plain)


def title(t: dict) -> str:
    p, k = t['params'], t['type']
    if k in EXTRA:
        return EXTRA[k]['title'](p)
    return {
        'dir': lambda: f'Create folder {p["path"]}', 'rename': lambda: f'Rename {p["path"]} → {p["dest"]}',
        'trash': lambda: f'Move {p["path"]} to the trash', 'symlink': lambda: f'Link {p["path"]} → {p["target"]}',
        'perms': lambda: f'Owner and permissions of {p["path"]}', 'subvolume': lambda: f'Create subvolume {p["path"]}',
        'snapshot': lambda: f'Snapshot {p["source"]} → {p["dest"]}', 'to-subvolume': lambda: f'Turn {p["path"]} into a subvolume',
        'btrfs-add': lambda: f'Add {p["device"]} to the btrfs pool at {p["target"]}',
        'btrfs-balance': lambda: f'Convert {p["target"]} to {p["data"]}/{p["metadata"]}', 'scrub': lambda: f'Scrub {p["target"]}',
        'btrfs-reclaim': lambda: f'Reclaim free space on {p["target"]}', 'btrfs-replace': lambda: f'Replace {p["old"]} with {p["device"]} in the pool at {p["target"]}',
        'btrfs-remove': lambda: f'Remove {p["device"]} from the pool at {p["target"]}', 'btrfs-resize': lambda: f'Grow {p["target"]} to fill device {p["devid"] or 1}',
        'subvolume-restore': lambda: f'Restore {p["path"]} from {p["source"]}', 'btrfs-quota': lambda: f'Turn on quotas for {p["target"]}',
        'mount': lambda: f'Mount {p["source"]}{"[" + p["subvol"] + "]" if p.get("subvol") else ""} at {p["target"]}',
        'mount-options': lambda: f'Mount options of {p["target"]}: {p["options"]}', 'unmount': lambda: f'Unmount {p["target"]}',
        'partition': lambda: f'Partition {p["disk"]}' + (f' and format it {p["fstype"]}' if p.get('fstype') else ''),
        'partition-add': lambda: f'Add partition {p["name"]} ({p["size"] or "the rest"}) on {p["disk"]}' + (f' and format it {p["fstype"]}' if p.get('fstype') else ''),
        'drive-tune': lambda: f'Tune {p["device"]}: ' + ', '.join(x for x in (
            p['scheduler'] and f'scheduler {p["scheduler"]}', p['read_ahead'] and f'read-ahead {p["read_ahead"]} KiB',
            p['spindown'] and f'spin down {p["spindown"]}', p['write_cache'] and f'write cache {p["write_cache"]}') if x),
        'format': lambda: f'Format {p["device"]} as {p["fstype"]}', 'label': lambda: f'Label {p["target"]} "{p["label"]}"',
        'btrfs-send': lambda: f'Send {p["source"]} to {p["dest_host"] or "this host"}:{p["dest"]}',
        'zfs-pool': lambda: f'Create ZFS pool {p["pool"]} ({p["level"]}) on {p["devices"]}',
        'zfs-dataset': lambda: f'Create ZFS dataset {p["dataset"]}', 'zfs-snapshot': lambda: f'Snapshot {p["dataset"]}@{p["name"]}',
        'zfs-send': lambda: f'Send {p["dataset"]}@{p["name"]} to {p["dest_host"] or "this host"}:{p["dest"]}',
        'zfs-scrub': lambda: f'Scrub ZFS pool {p["pool"]}',
        'zpool-online': lambda: f'{"Take offline" if p["state"] == "offline" else "Bring online"} {p["device"]} in ZFS pool {p["pool"]}',
        'lvm-vg': lambda: f'Create volume group {p["vg"]} on {p["devices"]}',
        'lvm-vg-extend': lambda: f'Add {p["device"]} to volume group {p["vg"]}', 'lvm-lv': lambda: f'Create volume {p["vg"]}/{p["lv"]} ({p["size"]})',
        'lvm-extend': lambda: f'Grow {p["vg"]}/{p["lv"]} to {p["size"]}', 'lvm-snapshot': lambda: f'Snapshot {p["vg"]}/{p["lv"]} as {p["name"]}',
    }[k]()


# ── the Ansible task that runs a step's Bash function: built here, and each task still carries every helper it runs ──
def shell_task(t: dict | str, cmd: str, changed: str = 'changed') -> dict:
    """One ansible.builtin.shell task that runs cmd in Bash. t is the step (its title names the task) or the name itself;
    the task counts as changed when its output holds the word changed."""
    return {'name': title(t) if isinstance(t, dict) else t, 'ansible.builtin.shell': {'cmd': cmd, 'executable': '/bin/bash'},
            'register': 'sf_out', 'changed_when': f"'{changed}' in sf_out.stdout"}


ANSIBLE_HEAD = ('APPLY=1; ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }; '
                'info() { :; }\n')


def ansible_head(extra: str = '') -> str:
    """The first lines of an exported step's Bash: APPLY=1 and the report helpers its function calls (ok, missing, a conflict
    that stops the task, a silent info), then extra, the step's own helpers (act, try, durable...). The task carries them all."""
    return ANSIBLE_HEAD + extra


def words_of(p: dict, args) -> list[str]:
    """A step's parameters as the words its Bash function takes, in the order of args: a yes/no is 1 or empty, and a parameter the
    step does not have (a plan saved before the field was added) is empty, not the word None."""
    return [('1' if v else '') if isinstance(v, bool) else '' if v is None else str(v) for v in (p.get(a) for a in args)]


def bash_fn(text: str, *names: str) -> str:
    """The Bash functions of these names, cut out of text, each with its newline: the export carries them whole. A function
    is either one line that ends in '; }', or runs to the first line that is a lone '}'."""
    out = []
    for name in names:
        m = re.search(rf'^{re.escape(name)}\(\) \{{(?:[^\n]*; \}}|.*?^\}})$', text, re.M | re.S)
        if not m:
            raise ValueError(f'no Bash function {name}() in the text')
        out.append(m[0] + '\n')
    return ''.join(out)


def titled(plan: dict) -> dict:
    """The plan with each task's title, for a page to show: the step's own words, which the UI does not hold for every type.
    A copy, since a stored plan's hash covers its tasks; a task whose params no longer fit its title gets the type's label."""
    def one(t):
        try:
            return title(t)
        except (KeyError, TypeError, ValueError, AttributeError):
            return TYPES.get(t.get('type'), {}).get('label') or str(t.get('type'))
    return {**plan, 'tasks': [{**t, 'title': one(t)} for t in plan.get('tasks') or []]}


def _same_task_key(kind: str, host: str, params: dict) -> str:
    """A task as a saved plan holds it, without empty fields: a field added since (an empty confirm) does not make it another."""
    return json.dumps([kind, host, {k: v for k, v in params.items() if v != ''}], sort_keys=True)


def normalize(body: dict, saving: bool = False, kept: frozenset = frozenset()) -> dict:
    """saving: a person is saving the plan, so every destructive step needs its target typed again. Steps whose spec says
    confirm_on_save gained that confirmation after plans holding them were saved, so a stored plan without it still
    normalizes for its deploy, script and playbook, and saving it again from code keeps it (and its hash) as it was.
    kept: such tasks as the stored plan already holds them (_same_task_key), which an edit of its other tasks leaves alone."""
    name = str(body.get('name') or '').strip()
    if not name or len(name) > 80 or '\n' in name:
        raise ValueError('give the plan a name (up to 80 characters)')
    tasks = []
    for i, t in enumerate(body.get('tasks') or [], 1):
        kind = t.get('type')
        spec = TYPES.get(kind)
        if not spec:
            raise ValueError(f'task {i}: unknown type {kind!r}')
        if not str(t.get('host') or '').strip():
            raise ValueError(f'task {i}: pick a host')
        host = host_name(t['host'], f'task {i}: the host')
        raw, params = t.get('params') or {}, {}
        for f in spec['fields']:
            v = raw.get(f['name'], f.get('default'))
            if f['kind'] == 'bool':
                params[f['name']] = bool(v)
                continue
            v = '' if v is None else str(v).strip()
            if not v:
                if f.get('required'):
                    raise ValueError(f'task {i} ({spec["label"]}): {f["label"]} is required')
                params[f['name']] = ''
                continue
            if f['kind'] == 'path':
                v = _path(v, f'task {i} {f["label"]}')
            elif f['kind'] == 'choice':
                if v not in f['options']:
                    raise ValueError(f'task {i}: {f["label"]} must be one of {", ".join(x for x in f["options"] if x)}')
            elif f['kind'] != 'confirm' and not CHECKS[f['kind']].fullmatch(v):
                raise ValueError(f'task {i} ({spec["label"]}): {f["label"]} {v!r} is not valid')
            params[f['name']] = v
        if kind in VALIDATE:
            VALIDATE[kind](params, f'task {i} ({spec["label"]})')
        later = spec.get('confirm_on_save') and (not saving or _same_task_key(kind, host, params) in kept)
        if spec.get('destructive') and (spec.get('confirm_of') or any(f['kind'] == 'confirm' for f in spec['fields'])) and not later:
            if params.get('devices'):
                params['devices'] = ' '.join(params['devices'].split())
                params['confirm'] = ' '.join(params.get('confirm', '').split())
            dev = params.get('partition') or params.get('device') or params.get('disk') or params.get('devices') or params.get(spec.get('confirm_of', ''))   # confirm_of: md-grow with no devices, secure-delete path
            if not dev or params.get('confirm') != dev:
                raise ValueError(f'task {i} ({spec["label"]}): type {dev or "the target"} again in the confirm field')
        tasks.append({'id': str(t.get('id') or f't{i}'), 'type': kind, 'host': host, 'params': params,
                      'note': one_line(t.get('note') or '')[:300]})
    out = {'name': name, 'notes': str(body.get('notes') or '')[:2000], 'tasks': tasks}
    if body.get('require_accept'):
        out['require_accept'] = [str(x)[:64] for x in body['require_accept'] if x]
        # the risks someone named as accepted when the plan was made (clone.save): only ones the plan requires, and as plain ids
        acc = [str(x)[:64] for x in body.get('accepted') or [] if x in out['require_accept'] and re.fullmatch(r'[A-Za-z0-9._:-]{1,64}', str(x))]
        if acc:
            out['accepted'] = acc
    return out


# ── checks against the index, in plan order ─────────────────────────────
class Host:
    """What the index knows about one host, plus the effect of the tasks checked so far."""

    def __init__(self, conn: Conn, h: dict):
        from .payloads import apply_btrfs, apply_lvs, apply_zpool_status, node_from_lsblk, parse_zpool_status
        self.conn, self.h = conn, h
        inv = conn.scalar('SELECT inventory_json FROM hosts WHERE host_id = :h', {'h': h['id']})
        inv = (inv if isinstance(inv, dict) else json.loads(inv or '{}')) or {}
        self.node = node_from_lsblk(inv['lsblk'], h['name']) if inv.get('lsblk') else {'disks': [], 'pools': []}
        if inv.get('zpool_status'):
            apply_zpool_status(self.node, parse_zpool_status(inv['zpool_status']))
        if inv.get('lvs'):
            apply_lvs(self.node, inv['lvs'])
        if inv.get('btrfs'):
            apply_btrfs(self.node, inv['btrfs'])
        self.mounted = {m['target']: m for m in h['mounts'] if m['state'] != 'gone'}
        self.made, self.gone, self.subvols, self.unmounted = set(), set(), set(), set()
        self.new_zpools, self.new_vgs, self.new_labels = set(), set(), set()
        self.btrfs_added: dict[str, int] = {}
        self.new_mounts: dict[str, dict] = {}

    def mount_at(self, path: str):
        """The mount holding path, counting mounts added and removed earlier in the plan."""
        best, fstype = None, None
        for t, m in list(self.mounted.items()) + list(self.new_mounts.items()):
            if t in self.unmounted and t not in self.new_mounts:
                continue
            if (t == '/' or path == t or path.startswith(t.rstrip('/') + '/')) and (best is None or len(t) > len(best)):
                best, fstype = t, m.get('fstype') or m.get('fs')
        return best, fstype

    def state(self, path: str) -> str:
        """'dir', 'file', 'link', 'missing', or 'unknown' when the index doesn't cover it."""
        for g in self.gone:
            if path == g or path.startswith(g + '/'):
                return 'missing'
        if path in self.made or path in self.new_mounts:
            return 'dir'
        if path in self.mounted and path not in self.unmounted:
            return 'dir'
        m = mount_of(self.h, path)
        if not m or m['state'] != 'indexed':
            return 'unknown'
        parent, name = posixpath.split(path)
        row = self.conn.all('SELECT f.is_directory, f.is_symlink FROM file_records f JOIN directories d ON d.dir_id = f.dir_id '
                            'WHERE d.mount_id = :m AND d.path = :p AND f.filename = :n', {'m': m['id'], 'p': parent, 'n': name})
        if not row:
            return 'missing'
        return 'link' if row[0][1] else 'dir' if row[0][0] else 'file'

    def size(self, path: str):
        m = mount_of(self.h, path)
        return subtree(self.conn, m, path) if m and m['state'] == 'indexed' else None

    def device(self, dev: str):
        name = dev.removeprefix('/dev/')
        for d in self.node['disks']:
            if d['dev'] == name:
                return {'kind': 'disk', 'disk': d, 'fs': None, 'parts': d['parts'], 'member': d.get('member')}
            for p in d['parts']:
                if p['dev'] == name:
                    return {'kind': 'part', 'disk': d, 'part': p, 'fs': p.get('fs'), 'member': p.get('member'), 'label': p.get('label')}
        return None

    def plan_partition(self, disk: dict, fs: str = '', label: str = '', size: int | None = None) -> None:
        """A partition an earlier task in the plan makes, so later tasks can name it. Numbered as the kernel will."""
        nums = [int(m.group(1)) for x in disk['parts'] if (m := re.search(r'(\d+)$', x['dev']))]
        sep = 'p' if disk['dev'][-1].isdigit() else ''
        disk['parts'].append({'dev': f'{disk["dev"]}{sep}{max(nums, default=0) + 1}', 'fs': fs or None, 'label': label or None, 'size': size})

    def mounted_from(self, dev: str) -> list[str]:
        """Mount points using dev or a partition on it (LUKS mappers included through their partition)."""
        info = self.device(dev)
        names = {dev.removeprefix('/dev/')}
        if info and info['kind'] == 'disk':
            names |= {p['dev'] for p in info['parts']}
        crypt = {p.get('crypt') for d in self.node['disks'] for p in d['parts'] if p['dev'] in names and p.get('crypt')}
        out = []
        for t, m in self.mounted.items():
            if t in self.unmounted and t not in self.new_mounts:
                continue
            src = (m.get('source') or '').split('[')[0].removeprefix('/dev/')
            if src in names or src.removeprefix('mapper/') in crypt:
                out.append(t)
        return sorted(out)

    def zpools(self) -> set:
        return {p['name'] for p in self.node['pools'] if p['type'] == 'zfs'} | self.new_zpools

    def vgs(self) -> set:
        return {p.get('vg') for p in self.node['pools'] if p['type'] == 'lvm'} | self.new_vgs

    def btrfs_pool(self, target: str) -> dict | None:
        src = (self.mounted.get(target, {}).get('source') or '').split('[')[0].removeprefix('/dev/')
        return next((p for p in self.node['pools'] if p['type'] == 'btrfs' and (src in p['members'] or src == p['name'])), None)

    def pool_devices(self, target: str) -> int:
        src = (self.mounted.get(target, {}).get('source') or '').split('[')[0].removeprefix('/dev/')
        for p in self.node['pools']:
            if p['type'] == 'btrfs' and (src in p['members'] or src == p['name']):
                return len(p['members']) + self.btrfs_added.get(target, 0)
        return 1 + self.btrfs_added.get(target, 0)

    def unallocated(self, target: str) -> int | None:
        from .health import unallocated
        src = (self.mounted.get(target, {}).get('source') or '').split('[')[0].removeprefix('/dev/')
        fs = next((f for f in self.node.get('btrfs_fs') or [] if src in f['members'] or src == f['name']), None)
        return unallocated(fs) if fs else None


def _users(conn, host, path):
    from .runtimes.docker import users_of
    try:
        return sorted({u['container'] for u in users_of(conn, host, path) if u['state'] == 'running'})
    except Exception:
        return []


def _same_task(a: dict, b: dict) -> bool:
    """Two tasks that do the same thing on the same host (the owner's removeoldshares, 2026-12-15, unmounted one share twice)."""
    return a['type'] == b['type'] and a['host'] == b['host'] and a['params'] == b['params']


def _twin(tasks: list[dict], i: int) -> int | None:
    """The task (1-based) that task i repeats: the one before it on its host, when that is the same. Only the one just before: a task between
    them may undo it (mount X, unmount X, mount X), and then the repeat is meant."""
    t = tasks[i - 1]
    j = next((j for j in range(i - 1, 0, -1) if tasks[j - 1]['host'] == t['host']), None)
    return j if j and _same_task(tasks[j - 1], t) else None


def check(conn: Conn, plan: dict) -> dict:
    hs, ctx, out = hosts(conn), {}, []
    for i, t in enumerate(plan['tasks'], 1):
        items = []
        say = lambda level, text: items.append({'level': level, 'text': text})   # noqa: E731
        if t['type'] in CONTROLLER:          # no host runs it: its check reads the connection it goes through
            EXTRA[t['type']]['check'](conn, None, {'name': t['host']}, t['params'], say)
            out.append({'task': i, 'title': title(t), 'host': t['host'], 'items': items})
            continue
        h = find_host(hs, t['host'])
        if not h:
            out.append({'task': i, 'title': title(t), 'items': [{'level': 'crit', 'text': f'{t["host"]} has not been scanned'}]})
            continue
        c = ctx.setdefault(h['name'], Host(conn, h))
        p, k = t['params'], t['type']
        _check_task(conn, c, h, k, p, say)
        containers = []
        for key in ('path', 'source', 'target', 'dest'):
            if p.get(key) and k in ('rename', 'trash', 'to-subvolume', 'unmount', 'perms', 'mount-options', 'archive'):
                containers += _users(conn, h['name'], p[key])
        if containers:
            names = sorted(set(containers))
            say('warn', f'running containers use this: {", ".join(names[:6])}{" …" if len(names) > 6 else ""}. Stop them first')
        if TYPES[k].get('destructive'):
            say('note', 'the script runs this destructive step only with --apply --destructive')
        twin = _twin(plan['tasks'], i)
        if twin:
            say('warn', f'the same as task {twin}: the script does it there and skips this one. Drop one of them')
        undo = {'unmount': ('mount', 'target'), 'trash': ('dir', 'path')}.get(k)
        if undo:
            for j, e in enumerate(plan['tasks'][:i - 1], 1):
                if e['type'] == undo[0] and e['host'] == t['host'] and e['params'].get(undo[1]) == p.get(undo[1]):
                    say('warn', f'undoes task {j}: every rerun of the script does both again. Drop one of them')
        out.append({'task': i, 'title': title(t), 'host': h['name'], 'items': items})
    from .copies import trash_findings      # the trash tasks taken together: the last copy of something, or the only one left
    for i, level, code, text in trash_findings(conn, hs, plan['tasks']):
        out[i - 1]['items'].append({'level': level, 'text': text, 'code': code})
    for fn in PLAN_CHECKS:
        for i, level, text in fn(conn, plan):
            out[i - 1]['items'].append({'level': level, 'text': text})
    levels = [x['level'] for t in out for x in t['items']]
    crit_count = levels.count('crit')
    warn_count = levels.count('warn')
    all_done = bool(out) and crit_count == 0 and warn_count == 0 and all(
        any(it['level'] == 'ok' and any(w in it['text'].lower() for w in ('already', 'matches', 'points to target'))
            for it in t['items'])
        and not any(it['level'] in ('crit', 'warn') or 'creates ' in it['text'] for it in t['items'])
        for t in out
    )
    return {'tasks': out, 'crit': crit_count, 'warn': warn_count, 'all_done': all_done}


def _check_task(conn, c: Host, h: dict, k: str, p: dict, say):
    if k in EXTRA:
        EXTRA[k]['check'](conn, c, h, p, say)
        return

    def parent_ok(path, what='parent folder'):
        par = posixpath.dirname(path)
        st = c.state(par)
        if st == 'missing':
            say('note', f'the {what} {par} does not exist yet: it is created')
        return st

    def same_fs(a, b):
        return c.mount_at(a)[0] == c.mount_at(b)[0]

    if k == 'dir':
        st = c.state(p['path'])
        if st == 'dir':
            say('ok', 'already exists: only owner and mode are checked')
        elif st in ('file', 'link'):
            say('crit', f'{p["path"]} exists and is a {st}')
        else:
            parent_ok(p['path'])
            say('ok' if st == 'missing' else 'note', f'creates {p["path"]}' + ('' if st == 'missing' else ' (not in the index; the script looks)'))
        c.made.add(p['path'])
    elif k in ('rename', 'trash', 'to-subvolume'):
        src = p['path']
        st = c.state(src)
        if st == 'missing':
            say('crit', f'{src} does not exist (or the last scan could not see it)')
        elif st == 'unknown':
            say('warn', f'{src} is not in the index; the script checks it')
        if src in c.mounted and src not in c.unmounted:
            say('crit', f'{src} is a mount point: unmount it instead')
        size = c.size(src) if st == 'dir' else None
        if size and size['entries']:
            say('ok', f'{size["files"]:,} files, {_fmt(size["bytes"])}')
        if k == 'rename':
            dst = p['dest']
            if c.state(dst) not in ('missing', 'unknown'):
                say('crit', f'{dst} already exists')
            elif parent_ok(dst) == 'missing':
                say('warn', f'create {posixpath.dirname(dst)} first (a Create folder task before this one)')
            if not same_fs(src, dst):
                say('crit', f'{dst} is on another filesystem ({c.mount_at(dst)[0]}): a Moves step copies between disks')
            else:
                say('note', 'same filesystem: an instant rename (unless it crosses a btrfs subvolume; the script checks)')
            c.gone.add(src)
            c.made.add(dst)
        elif k == 'trash':
            say('note', 'goes to the host\'s one trash, .storageforge-trash/<date>/ on the local drive with the most free space when the script '
                        'runs. On that drive it is a rename; from another drive every byte is copied first, and the space comes back here '
                        'at once and there when you empty the trash')
            c.gone.add(src)
        else:
            if c.mount_at(src)[1] != 'btrfs':
                say('crit', f'{src} is not on btrfs')
            if src in c.subvols:
                say('note', 'already a subvolume by then')
            c.subvols.add(src)
    elif k == 'symlink':
        st = c.state(p['path'])
        if st == 'link':
            say('note', 'a link exists there; the script reports a conflict if it points elsewhere')
        elif st in ('dir', 'file'):
            say('crit', f'{p["path"]} exists and is a {st}')
        if c.state(p['target']) == 'missing':
            say('warn', f'{p["target"]} does not exist: the link dangles until it does')
        c.made.add(p['path'])
    elif k == 'perms':
        st = c.state(p['path'])
        if st == 'missing':
            say('crit', f'{p["path"]} does not exist')
        if not (p['owner'] or p['group'] or p['mode']):
            say('crit', 'set an owner, a group or a mode')
        if p['recursive'] and st == 'dir':
            size = c.size(p['path'])
            if size:
                say('note', f'changes owner and group of {size["entries"]:,} entries')
    elif k in ('subvolume', 'snapshot'):
        path = p['path'] if k == 'subvolume' else p['dest']
        mnt, fstype = c.mount_at(path)
        if fstype != 'btrfs':
            say('crit', f'{posixpath.dirname(path)} is on {fstype or "an unknown filesystem"} ({mnt}), not btrfs')
        st = c.state(path)
        if st != 'missing' and st != 'unknown':
            say('crit', f'{path} already exists')
        parent_ok(path)
        if k == 'snapshot':
            src = p['source']
            smnt, sfs = c.mount_at(src)
            if sfs != 'btrfs':
                say('crit', f'{src} is not on btrfs')
            elif src not in c.subvols and not (src in c.mounted and 'subvol' in str(c.mounted[src].get('source', '')) or
                                               '[' in str(c.mounted.get(src, {}).get('source', ''))):
                say('warn', f'{src} must be a subvolume (a mounted subvolume or one created earlier in the plan); the script checks')
            src_dev = (c.mounted.get(smnt, {}).get('source') or '').split('[')[0]
            dst_dev = (c.mounted.get(mnt, {}).get('source') or '').split('[')[0]
            if src_dev and dst_dev and src_dev != dst_dev:
                say('crit', 'a snapshot must be on the same btrfs filesystem as its subvolume')
            say('ok', f'{"read-only" if p["readonly"] else "writable"} snapshot; it shares all data until files change')
        else:
            say('ok', 'new subvolume' + (' without copy-on-write' if p['nocow'] else ''))
        c.subvols.add(path)
        c.made.add(path)
    elif k == 'mount':
        tgt = p['target']
        if tgt in c.mounted and tgt not in c.unmounted:
            say('crit', f'{tgt} is already mounted ({c.mounted[tgt]["fstype"]}): change its options, or unmount it first')
        if p['subvol'] and p['fstype'] != 'btrfs':
            say('crit', 'a subvolume needs fstype btrfs')
        src = p['source']
        m = re.match(r'(UUID|LABEL)=(.+)', src)
        if m:
            key = m.group(1).lower()
            found = [x for d in c.node['disks'] for x in d['parts'] if (x.get(key) or '').lower() == m.group(2).lower()]
            found += [x for x in c.node['pools'] if (x.get(key) or '').lower() == m.group(2).lower()]
            if not found:
                if not (key == 'label' and m.group(2).lower() in c.new_labels):
                    say('warn', f'no device with {src} was seen by the last scan')
            elif found[0].get('fs') and found[0]['fs'] != p['fstype'] and p['fstype'] != 'none':
                say('warn', f'{src} holds {found[0]["fs"]}, not {p["fstype"]}')
            else:
                say('ok', f'{src} is {found[0].get("dev") or found[0].get("name")}')
        net = p['fstype'] in ('nfs', 'nfs4', 'cifs')
        opts = p['options'].split(',') if p['options'] else []
        if 'nofail' not in opts:
            say('note', 'without nofail, boot waits (and can stop) if it is missing')
        if net and '_netdev' not in opts:
            say('note', 'network mounts want _netdev (and x-systemd.automount)')
        st = c.state(tgt)
        if st == 'missing':
            say('note', f'{tgt} is created')
        elif st == 'dir':
            size = c.size(tgt)
            if size and size['entries'] > 1:
                say('warn', f'{tgt} already holds {size["files"]:,} files: they are hidden while it is mounted')
        c.new_mounts[tgt] = {'fstype': p['fstype'], 'source': src}
        c.unmounted.discard(tgt)
    elif k == 'mount-options':
        tgt = p['target']
        if tgt not in c.mounted and tgt not in c.new_mounts:
            say('crit', f'{tgt} is not mounted')
        else:
            cur = ','.join(o for o in str((c.mounted.get(tgt) or {}).get('options') or '').split(',') if o)
            say('ok', f'now: {cur or "?"}')
            if c.mount_at(tgt)[1] == 'btrfs':
                say('note', 'btrfs takes filesystem-wide options (compress, ...) from whichever subvolume mounts first')
    elif k == 'unmount':
        tgt = p['target']
        if tgt in OS_MOUNTS or tgt == '/home':
            say('crit', f'{tgt} belongs to the running system')
        if tgt not in c.mounted and tgt not in c.new_mounts:
            say('warn', f'{tgt} is not mounted now; only its fstab line is looked at')
        inside = [t for t in c.mounted if t != tgt and t.startswith(tgt.rstrip('/') + '/') and t not in c.unmounted]
        if inside:
            say('crit', f'mounted inside it: {", ".join(inside[:5])}. Unmount those first (earlier in the plan)')
        c.unmounted.add(tgt)
        c.new_mounts.pop(tgt, None)
    elif k == 'partition-add':
        info = c.device(p['disk'])
        if not info:
            say('crit', f'{p["disk"]} was not seen by the last scan of {h["name"]}')
            return
        if info['kind'] != 'disk':
            say('crit', f'{p["disk"]} is a partition; pick its disk')
            return
        used = c.mounted_from(p['disk'])
        if used:
            say('crit', f'{p["disk"]} is in use: mounted at {", ".join(used[:6])}. Nothing on it may be mounted while its table changes')
        if info.get('member') or any(x.get('member') for x in info['parts']):
            say('crit', f'{p["disk"]} belongs to {info.get("member") or "a pool"}')
        table = (info['disk'].get('table') or '').lower()
        if info['parts'] and table and table != 'gpt':
            say('crit', f'{p["disk"]} has a {table} table: added partitions need GPT, whose names tell a rerun they are done')
        size, taken = info['disk'].get('size') or 0, sum(x.get('size') or 0 for x in info['parts'])
        if p['size'] and size:
            want = float(p['size'][:-1]) * 1024 ** ('KMGTP'.index(p['size'][-1]) + 1)
            if want > size - taken:
                say('crit', f'{p["size"]} does not fit: {_fmt(size - taken)} is left on {p["disk"]}')
        if p['label'] and len(p['label']) > LABEL_MAX.get(p['fstype'], 64):
            say('warn', f'{p["fstype"]} labels hold {LABEL_MAX[p["fstype"]]} characters; mkfs may refuse this one')
        try:
            mkfs_args(p['fstype'], p['mkfs'])
        except ValueError as exc:
            say('crit', str(exc))
        if not used:
            say('ok', f'{info["disk"].get("model") or p["disk"]}: {_fmt(size - taken)} free' if size else p['disk'])
        c.plan_partition(info['disk'], p['fstype'], p['label'],
                         int(float(p['size'][:-1]) * 1024 ** ('KMGTP'.index(p['size'][-1]) + 1)) if p['size'] else max(size - taken, 0))
    elif k == 'drive-tune':
        info = c.device(p['device'])
        if not info:
            say('crit', f'{p["device"]} was not seen by the last scan of {h["name"]}')
            return
        if info['kind'] != 'disk':
            say('crit', f'{p["device"]} is a partition; these settings belong to the whole disk')
        if not any(p[x] for x in ('scheduler', 'read_ahead', 'spindown', 'write_cache')):
            say('crit', 'choose at least one setting')
        media = (info['disk'].get('media') or '').lower()
        if p['spindown'] and p['spindown'] != 'off' and media in ('ssd', 'nvme'):
            say('warn', f'{p["device"]} is {media}: it has nothing to spin down')
        if p['spindown'] and p['spindown'] != 'off' and c.mounted_from(p['device']):
            say('note', 'a drive that is written to often wakes each time, and frequent spin-ups wear it')
        if p['write_cache'] == 'off':
            say('note', 'writes get much slower with the write cache off')
        if p['spindown'] or p['write_cache']:
            say('note', 'spin-down and write cache use hdparm, which SATA drives answer and most others do not')
    elif k in ('partition', 'format', 'btrfs-add'):
        dev = p.get('disk') or p.get('device')
        info = c.device(dev)
        if not info:
            say('crit', f'{dev} was not seen by the last scan of {h["name"]}')
            return
        if p.get('mkfs') is not None:
            try:
                mkfs_args(p['fstype'], p['mkfs'])
            except ValueError as exc:
                say('crit', str(exc))
        if k == 'partition' and info['kind'] != 'disk':
            say('crit', f'{dev} is a partition; pick its disk')
        used = c.mounted_from(dev)
        if used:
            os_use = [u for u in used if u in OS_MOUNTS or u == '/home']
            say('crit', f'{dev} is in use: mounted at {", ".join(used[:6])}' + (' (the operating system disk)' if os_use else ''))
        if info.get('member') or (info['kind'] == 'disk' and any(x.get('member') for x in info['parts'])):
            say('crit', f'{dev} belongs to {info.get("member") or "a pool"}')
        if k == 'partition':
            if info['parts'] and not p['wipe']:
                say('crit', f'{dev} has {len(info["parts"])} partition(s): tick "replace them" to wipe it')
            elif info['parts']:
                say('warn', 'replaces: ' + ', '.join(f'{x["dev"]} ({x.get("fs") or "no fs"})' for x in info['parts']))
            size = info['disk'].get('size')
            say('ok', f'{info["disk"].get("model") or dev} · {_fmt(size)}' if size else dev)
            if p.get('secure_wipe'):
                say('warn', f'securely wipes {dev} ({p["secure_wipe"]}) before partitioning')
        else:
            fs = info.get('fs') or (info['kind'] == 'disk' and info['parts'] and 'partitions') or None
            if fs and not p['wipe']:
                say('crit', f'{dev} holds {fs}: tick the box to destroy it')
            elif fs:
                say('warn', f'destroys the {fs} on {dev}' + (f' ("{info["label"]}")' if info.get('label') else ''))
            if p.get('secure_wipe'):
                say('warn', f'securely wipes {dev} ({p["secure_wipe"]}) before formatting')
            if k == 'btrfs-add':
                mnt, fstype = c.mount_at(p['target'])
                if fstype != 'btrfs' or mnt != p['target']:
                    say('crit', f'{p["target"]} is not a mounted btrfs filesystem')
                say('note', 'existing data stays on the old devices until a balance spreads it')
                c.btrfs_added[p['target']] = c.btrfs_added.get(p['target'], 0) + 1
            elif p.get('label') and len(p['label']) > LABEL_MAX.get(p['fstype'], 64):
                say('crit', f'{p["fstype"]} labels are at most {LABEL_MAX[p["fstype"]]} characters')
        if k != 'btrfs-add' and p.get('label') and (k == 'format' or p.get('fstype')):
            c.new_labels.add(p['label'].lower())
        if k == 'partition' and info['kind'] == 'disk':
            info['disk']['parts'] = []
            c.plan_partition(info['disk'], p.get('fstype'), p.get('label'))
    elif k == 'label':
        tgt = p['target']
        if tgt.startswith('/dev/'):
            info = c.device(tgt)
            fs = info and info.get('fs')
            if not info:
                say('crit', f'{tgt} was not seen by the last scan')
        else:
            mnt, fs = c.mount_at(tgt)
            if mnt != tgt:
                say('crit', f'{tgt} is not a mount point')
        if fs and len(p['label']) > LABEL_MAX.get(fs, 64):
            say('crit', f'{fs} labels are at most {LABEL_MAX[fs]} characters')
        if fs == 'xfs' and not tgt.startswith('/dev/'):
            say('crit', 'xfs labels change only while unmounted')
        if fs and fs not in LABEL_MAX:
            say('warn', f'labels on {fs} are not handled by the script')
    elif k in ('btrfs-balance', 'scrub'):
        mnt, fstype = c.mount_at(p['target'])
        if fstype != 'btrfs' or mnt != p['target']:
            say('crit', f'{p["target"]} is not a mounted btrfs filesystem')
        if k == 'btrfs-balance':
            n = c.pool_devices(p['target'])
            for kind in ('data', 'metadata'):
                need = MIN_DEVICES[p[kind]]
                if n < need:
                    say('crit', f'{p[kind]} needs {need} devices; this filesystem has {n}')
            room = max(MIN_DEVICES[p['data']], MIN_DEVICES[p['metadata']]) * 2**28
            free = c.unallocated(p['target'])
            if free is not None and free < room:
                say('warn', f'{p["target"]} has only {free / 2**30:.2f} GiB unallocated at the last scan: the script reclaims half-empty '
                            'chunks first, and stops without converting if that frees too little')
            if 'raid5' in (p['data'], p['metadata']) or 'raid6' in (p['data'], p['metadata']):
                say('warn', 'btrfs raid5/6 still has a write hole; raid1/raid1c3 is the safe choice')
            say('note', 'a balance runs in the background for hours; the script starts it (btrfs balance status follows it)')
        else:
            say('note', 'reads every block and checks it; runs in the background')
    elif k in ('btrfs-reclaim', 'btrfs-replace', 'btrfs-remove', 'btrfs-resize', 'btrfs-quota'):
        mnt, fstype = c.mount_at(p['target'])
        if fstype != 'btrfs' or mnt != p['target']:
            say('crit', f'{p["target"]} is not a mounted btrfs filesystem')
        if k == 'btrfs-reclaim':
            for name in ('dusage', 'musage'):
                if p[name] and int(p[name]) > 100:
                    say('crit', f'{name} is a percentage: 0 to 100')
            say('note', 'a balance runs in the background and slows the disks while it does')
        elif k == 'btrfs-replace':
            if p['old'] == 'missing':
                say('crit', 'give the missing device by its id: btrfs filesystem show lists it')
            _check_devices(c, h, [p['device']], p['wipe'], say)
            say('note', 'the pool stays in use; a larger device needs a "Grow to fill a device" task afterwards')
        elif k == 'btrfs-remove':
            pool = c.btrfs_pool(p['target'])
            n = len(pool['members']) if pool else 1
            for level in filter(None, (pool.get('level'), pool.get('meta_level')) if pool else ()):
                if n - 1 < MIN_DEVICES.get(level, 1):
                    say('crit', f'{level} needs {MIN_DEVICES[level]} devices; this leaves {n - 1}. Convert the profile first')
            if n < 2:
                say('crit', 'this filesystem has one device: there is nowhere for its data to go')
            say('warn', 'runs until all its data has moved, which can take hours, and blocks the rest of the plan until then')
        elif k == 'btrfs-quota':
            say('warn', 'quotas cost some speed on busy filesystems and with many snapshots')
    elif k == 'subvolume-restore':
        for path in (p['source'], p['path']):
            if c.mount_at(path)[1] not in ('btrfs', None):
                say('crit', f'{path} is not on btrfs')
        if c.mount_at(p['path'])[0] == p['path']:
            say('crit', f'{p["path"]} is a mount point and can\'t be swapped: mount the top level (subvolid=5) and give its path there')
        if p['source'] == p['path'] or p['source'].startswith(p['path'].rstrip('/') + '/'):
            say('crit', 'the snapshot is inside the subvolume being replaced: move it out first')
        say('warn', 'whatever has files open in it keeps using the old copy: stop those first')
        say('note', 'the current subvolume is kept beside it as <name>.before-restore-<time>; nothing is deleted')
    elif k == 'btrfs-send':
        if c.mount_at(p['source'])[1] not in ('btrfs', None):
            say('crit', f'{p["source"]} is not on btrfs')
        if p['parent'] and p['parent'] == p['source']:
            say('crit', 'the earlier snapshot is the one being sent')
        hs = hosts(conn)
        other = find_host(hs, p['dest_host'].split('@')[-1]) if p['dest_host'] else h
        dm = other and mount_of(other, p['dest'])
        for level, text in receiving.check(conn, hs, h, p['dest_host'], 'btrfs', p['dest'], name=posixpath.basename(p['source'])):
            say(level, text)
        if dm and (dm['fstype'] or '').lower() != 'btrfs':
            say('crit', f'{p["dest"]} is on {dm["fstype"]} on {other["name"]}, not btrfs')
        elif dm:
            say('ok', f'{p["dest"]} is on btrfs on {other["name"]}')
        say('note', 'the snapshot must be read-only: the script checks' + ('' if p['parent'] else '. No earlier snapshot, so all of it is copied'))
    elif k == 'zfs-pool':
        if p['pool'] in c.zpools():
            say('ok', f'pool {p["pool"]} already exists: nothing to do')
            return
        devs = p['devices'].split()
        if len(devs) < ZPOOL_MIN[p['level']]:
            say('crit', f'{p["level"]} needs at least {ZPOOL_MIN[p["level"]]} devices')
        _check_devices(c, h, devs, p['wipe'], say)
        if any(re.fullmatch(r'/dev/(sd[a-z]+|vd[a-z]+)\d*', d) for d in devs):
            say('warn', 'sdX names can change at boot: /dev/disk/by-id/... names are safer for a pool')
        for o in filter(None, (p['pool_props'] + ',' + p['fs_props']).split(',')):
            if '=' not in o:
                say('crit', f'{o} is not property=value')
        c.new_zpools.add(p['pool'])
    elif k == 'zfs-dataset':
        pool = p['dataset'].split('/')[0]
        if c.zpools() and pool not in c.zpools():
            say('crit', f'there is no pool {pool} on {h["name"]}')
        elif not c.zpools():
            say('note', f'no ZFS pool in the last scan of {h["name"]}; the script checks')
        for o in filter(None, p['options'].split(',')):
            if '=' not in o:
                say('crit', f'{o} is not property=value')
    elif k in ('zfs-snapshot', 'zfs-scrub', 'zpool-online'):
        pool = (p.get('dataset') or p['pool']).split('/')[0]
        if c.zpools() and pool not in c.zpools():
            say('crit', f'there is no pool {pool} on {h["name"]}')
        elif k == 'zfs-scrub':
            say('note', 'reads every block and checks it; runs in the background')
        elif k == 'zpool-online':
            say('note', f'marks {p["device"]} {p["state"]} in {pool}')
    elif k == 'zfs-send':
        pool = p['dataset'].split('/')[0]
        if c.zpools() and pool not in c.zpools():
            say('crit', f'there is no pool {pool} on {h["name"]}')
        if '/' not in p['dest']:
            say('crit', f'{p["dest"]} is a whole pool, and receiving onto one means overwriting it: give pool/name')
        if p['base'] and p['base'] == p['name']:
            say('crit', 'the earlier snapshot is the one being sent')
        for level, text in receiving.check(conn, hosts(conn), h, p['dest_host'], 'zfs', p['dest'], name=p['name']):
            say(level, text)
        say('note', 'received with -u, so it is not mounted over anything there' + ('' if p['base'] else '. No earlier snapshot, so all of it is copied'))
    elif k in ('lvm-vg', 'lvm-vg-extend'):
        if k == 'lvm-vg' and p['vg'] in c.vgs():
            say('ok', f'volume group {p["vg"]} already exists: nothing to do')
            return
        _check_devices(c, h, p['devices'].split() if k == 'lvm-vg' else [p['device']], p['wipe'], say)
        if k == 'lvm-vg':
            c.new_vgs.add(p['vg'])
    elif k in ('lvm-lv', 'lvm-extend', 'lvm-snapshot'):
        if k == 'lvm-extend':
            say('note', 'only grows: a size at or below the current one changes nothing')
        elif k == 'lvm-snapshot' and p['size']:
            say('warn', f'if {p["size"]} of changes is reached while you keep it, the snapshot stops working: extend or remove it before then')
        elif k == 'lvm-snapshot':
            say('note', 'no size: this only works for a thin volume')
        if k == 'lvm-lv' and p['label'] and p['fstype'] and len(p['label']) > LABEL_MAX.get(p['fstype'], 64):
            say('crit', f'{p["fstype"]} labels are at most {LABEL_MAX[p["fstype"]]} characters')
        if c.vgs() - {None} and p['vg'] not in c.vgs():
            say('warn', f'volume group {p["vg"]} was not seen by the last scan; the script checks')


def _check_devices(c: Host, h: dict, devs: list, wipe: bool, say):
    """Devices about to join a ZFS pool or a volume group: seen by the scan, unused, overwritten only when allowed."""
    for dev in devs:
        info = c.device(dev)
        if not info:
            if dev.startswith('/dev/disk/') or dev.startswith('/dev/mapper/'):
                say('note', f'{dev}: the scan knows short names only; the script checks that it is free')
            else:
                say('crit', f'{dev} was not seen by the last scan of {h["name"]}')
            continue
        used = c.mounted_from(dev)
        if used:
            say('crit', f'{dev} is in use: mounted at {", ".join(used[:6])}')
        if info.get('member') or (info['kind'] == 'disk' and any(x.get('member') for x in info['parts'])):
            say('crit', f'{dev} belongs to {info.get("member") or "a pool"}')
        fs = info.get('fs') or (info['kind'] == 'disk' and info['parts'] and 'partitions') or None
        if fs and not wipe:
            say('crit', f'{dev} holds {fs}: tick the box to destroy it')
        elif fs:
            say('warn', f'destroys the {fs} on {dev}')


# ── storage ─────────────────────────────────────────────────────────────
def _hashed(t: dict) -> dict:
    late = {f['name'] for f in TYPES.get(t.get('type'), {}).get('fields', ()) if f.get('added')}
    return {**t, 'params': {k: v for k, v in (t.get('params') or {}).items() if k not in late or v}}


def plan_hash(plan: dict) -> str:
    return hashlib.sha256(json.dumps([_hashed(t) for t in plan.get('tasks') or []], sort_keys=True).encode()).hexdigest()[:16]


def _ran_at(marks: list[dict], plan_id: int, plan: dict) -> int | None:
    """When this plan, as it is now, last finished on all its hosts. Editing it makes it a plan to run again."""
    from . import deploy
    return deploy.finished_at(marks, str(plan_id), plan_hash(plan))


def list_plans(conn: Conn) -> list[dict]:
    from . import deploy
    marks = deploy.deployed(conn, kind='changes')
    out = []
    for r in conn.all('SELECT plan_id, name, body_json, updated_at FROM change_plans ORDER BY name'):
        body = json.loads(r[2])
        out.append({'id': r[0], 'name': r[1], 'tasks': len(body.get('tasks') or []), 'updated_at': r[3],
                    'ran_at': _ran_at(marks, r[0], body)})
    return out


def get_plan(conn: Conn, plan_id: int) -> dict:
    from . import deploy
    rows = conn.all('SELECT plan_id, body_json, updated_at FROM change_plans WHERE plan_id = :i', {'i': plan_id})
    if not rows:
        raise LookupError(f'no change plan #{plan_id}')
    body = json.loads(rows[0][1])
    return {'id': rows[0][0], **body, 'updated_at': rows[0][2],
            'ran_at': _ran_at(deploy.deployed(conn, kind='changes'), rows[0][0], body)}


def origin_refusal(body: dict, origin: str | None) -> str | None:
    """Why a plan with these tasks may not be saved from this origin (ORIGIN_ONLY, ORIGIN_FIELDS), or None."""
    for i, t in enumerate((body or {}).get('tasks') or [], 1):
        if not isinstance(t, dict):
            continue
        need = ORIGIN_ONLY.get(t.get('type'))
        if need and need[0] != origin:
            return f'task {i}: {need[1]}'
        for (kind, field), (want, why) in ORIGIN_FIELDS.items():
            if t.get('type') == kind and ((t.get('params') or {}).get(field) not in (None, '')) and want != origin:
                return f'task {i}: {why}'
    return None


def save_plan(conn: Conn, body: dict, actor: str, plan_id: int | None = None, typed: bool = False, origin: str | None = None) -> int:
    """typed: a person saves it (the web routes, the OS page, the rollback stager), so each destructive step needs its target
    typed again; a confirm_on_save step the stored plan already holds unchanged keeps going without one. origin: the part of the
    controller saving it, for the steps only that part saves (ORIGIN_ONLY): any other save of them is refused."""
    from .cloudinit_store import lock_plan_versions

    if (why := origin_refusal(body, origin)):
        raise ValueError(why)

    kept = frozenset()
    if typed and plan_id is not None:
        try:
            kept = frozenset(_same_task_key(t['type'], t['host'], t.get('params') or {}) for t in get_plan(conn, plan_id).get('tasks') or [])
        except LookupError:
            pass
    plan = normalize(prepare(conn, body), saving=typed, kept=kept)
    if plan_id is not None:     # the restore tests an earlier version installed, kept before an edit can drop them (pqallow.legacy_pin)
        from . import pqallow
        pqallow.legacy_pin(conn)
    with conn.tx():
        lock_plan_versions(conn, plan)
        return planstore.save(conn, 'change_plans', plan, actor, plan_id,
                              exists='a plan named "{name}" already exists', missing='no change plan #{id}')


def stage(conn: Conn, name: str, tasks: list[dict], actor: str, on_clash: str = 'replace', typed: bool = False) -> int:
    """Tasks staged as the plan called name (any case), made when there is none; returns its id. on_clash says what
    happens to a plan already there: 'replace' swaps its tasks for these, 'append' adds these after its own."""
    if on_clash not in ('replace', 'append'):
        raise ValueError(f'on_clash must be replace or append, not {on_clash!r}')
    pid = conn.scalar('SELECT plan_id FROM change_plans WHERE lower(name) = lower(:n)', {'n': name})
    if pid and on_clash == 'append':
        tasks = (get_plan(conn, pid).get('tasks') or []) + list(tasks)
    return save_plan(conn, {'name': name, 'tasks': tasks}, actor, pid, typed=typed)


def delete_plan(conn: Conn, plan_id: int):
    from . import pqallow
    pqallow.legacy_pin(conn)        # the timers it installed stay on their hosts: their names are kept for a plan that replaces them
    conn.execute('DELETE FROM change_plans WHERE plan_id = :i', {'i': plan_id})
    conn.execute("DELETE FROM deployed WHERE kind = 'changes' AND ref = :r", {'r': str(plan_id)})    # ids can be reused


def mark_ran(conn: Conn, plan_id: int, actor: str) -> dict:
    from . import deploy
    plan = get_plan(conn, plan_id)
    digest = plan_hash(plan)
    hs, order = hosts(conn), []
    for t in plan.get('tasks') or []:
        h = find_host(hs, t['host'])
        name = h['name'] if h else t['host']
        if name not in order:
            order.append(name)
    with conn.tx():
        for h in order:
            deploy.mark_deployed(conn, h, 'changes', str(plan_id), digest, {'name': plan['name'], 'hosts': order}, actor)
    return get_plan(conn, plan_id)


# ── the Bash script ─────────────────────────────────────────────────────
ARGS = {'dir': ('path', 'owner', 'group', 'mode'), 'rename': ('path', 'dest'), 'trash': ('path',),
        'symlink': ('path', 'target'), 'perms': ('path', 'owner', 'group', 'mode', 'recursive'),
        'subvolume': ('path', 'nocow'), 'snapshot': ('source', 'dest', 'readonly'), 'to-subvolume': ('path',),
        'btrfs-add': ('device', 'target', 'wipe'), 'btrfs-balance': ('target', 'data', 'metadata'), 'scrub': ('target',),
        'btrfs-reclaim': ('target', 'dusage', 'musage'), 'btrfs-replace': ('target', 'old', 'device', 'wipe'), 'btrfs-remove': ('target', 'device'),
        'btrfs-resize': ('target', 'devid'), 'subvolume-restore': ('source', 'path'), 'btrfs-quota': ('target',),
        'mount': ('source', 'subvol', 'target', 'fstype', 'options', 'fsck_pass'), 'mount-options': ('target', 'options'),
        'unmount': ('target',), 'partition': ('disk', 'fstype', 'label', 'wipe', 'table', 'flag', 'mkfs', 'secure_wipe'),
        'partition-add': ('disk', 'name', 'size', 'fstype', 'label', 'flag', 'mkfs'),
        'drive-tune': ('device', 'scheduler', 'read_ahead', 'spindown', 'write_cache'), 'format': ('device', 'fstype', 'label', 'wipe', 'mkfs', 'secure_wipe'),
        'label': ('target', 'label'), 'btrfs-send': ('source', 'parent', 'dest'),
        'zfs-pool': ('pool', 'level', 'devices', 'mountpoint', 'wipe', 'ashift', 'pool_props', 'fs_props'), 'zfs-dataset': ('dataset', 'mountpoint', 'options'),
        'zfs-snapshot': ('dataset', 'name', 'recursive'), 'zfs-send': ('dataset', 'name', 'base', 'dest', 'recursive', 'raw'),
        'zfs-scrub': ('pool',), 'zpool-online': ('pool', 'device', 'state'), 'lvm-vg': ('vg', 'devices', 'wipe'), 'lvm-vg-extend': ('vg', 'device', 'wipe'),
        'lvm-lv': ('vg', 'lv', 'size', 'fstype', 'label'), 'lvm-extend': ('vg', 'lv', 'size'), 'lvm-snapshot': ('vg', 'lv', 'name', 'size')}


# step types that send to another host through receiving.py: the tool is the part of the type before -send (vm-send adds itself)
SEND_TYPES = ['btrfs-send', 'zfs-send']


def step_send(conn: Conn, hs: dict, t: dict, owner: str) -> dict:
    """What a send step is to receiving.py."""
    return receiving.send(conn, hs, find_host(hs, t['host']), t['host'], t['params']['dest_host'], t['type'].split('-')[0], t['params']['dest'], owner,
                          recursive=t['params'].get('recursive', False))


def sends(conn: Conn, plan: dict, owner: str) -> list[dict]:
    """This plan's sends to other hosts."""
    hs = hosts(conn)
    return receiving.only_between_hosts([step_send(conn, hs, t, owner) for t in plan['tasks'] if t['type'] in SEND_TYPES])


def receivers(conn: Conn, plan: dict) -> list[str]:
    """The hosts this plan's sends reach, each through a signed run of its own: what the audit row of a deploy names."""
    return receiving.receivers(sends(conn, normalize(plan), 'c0'))


def deploy_items(db, conn: Conn, plan: dict, mode: str, actor: str, destructive: bool = False) -> list[dict]:
    """deploy.start_group items: the plan's script on each of its hosts, in the order the plan first uses them.
    An apply that ends clean on every host marks the plan as ran; one that skipped drive tasks has not finished."""
    from . import deploy
    plan_id, digest = plan.get('id'), plan_hash(plan)
    owner = f'c{plan_id or 0}'
    plan = normalize(plan)
    for fn in DEPLOY_CHECKS:
        fn(conn, plan, mode)
    hs, order, runs = hosts(conn), [], []        # runs: a host's script, or a step the controller carries out, in the order the plan first uses them
    scripted = set()                             # the hosts with a script in runs: a controller step on a host does not stand for its script
    for t in plan['tasks']:
        if t['type'] in CONTROLLER:
            runs.append(t)
            if t['host'] not in order:
                order.append(t['host'])
            continue
        h = find_host(hs, t['host'])
        name = h['name'] if h else t['host']
        if name not in order:
            order.append(name)
        if name not in scripted:
            scripted.add(name)
            runs.append(name)
    allows: dict = {}
    text = script(conn, plan, owner=owner, allows=allows)
    args = (['--apply'] + (['--destructive'] if destructive else [])) if mode == 'apply' else []
    if mode == 'apply' and destructive:          # the risks accepted when the plan was made; any other still stops its step
        for rid in plan.get('accepted') or []:
            args += ['--accept', rid]
    before, after = receiving.items(db, conn, sends(conn, plan, owner), owner, mode, actor, plan['name'], one_off=True)

    # the restore tests the script writes or takes off on each host: a run that ends clean replaces each one's timer, an earlier version's included
    tests: dict[str, list] = {}
    for t in plan['tasks']:
        if t['type'] == 'restore-test' and (t.get('params') or {}).get('name'):
            tests.setdefault((find_host(hs, t['host']) or {}).get('name') or t['host'], []).append(t['params']['name'])

    def mark(host, script=True):
        """script: the hook of the host's script. A step the controller carries out on that host installs nothing there: what the
        host's restore tests allow is left to the script's own run, which may still fail."""
        def hook(res):
            if script and (any(k[2] == host for k in allows) or host in tests):
                from . import pqallow
                with deploy.hook_conn(db) as c0:
                    if any(k[2] == host for k in allows):        # what its steps installed there (a scheduled restore test) allows now
                        pqallow.installed(c0, allows, host, res.get('status', 'ok'))
                    if res.get('status', 'ok') == 'ok' and 'destructive, skipped' not in res['output'] \
                            and ' not accepted: rerun with --accept ' not in res['output']:
                        pqallow.legacy_cover(c0, host, tests.get(host))
            fw_done = False
            if 'LOCK-ROLLBACK armed' in res['output']:   # a lockdown under its own unit (steps_lockdown.py): confirmed apart
                from . import lockdown
                mine = [t for t in plan['tasks'] if ((find_host(hs, t['host']) or {}).get('name') or t['host']) == host]
                with deploy.hook_conn(db) as c0:
                    kind = lockdown.confirm_kind(c0, host, mine)
                if kind:
                    # an enforce, or the absent of a locked host: not the generic confirm, but the sequence over the storage network
                    # alone (lockdown.confirm_sequence), which confirms the storage network rules' unit too when this run armed it
                    locked = next((t['params'] for t in reversed(mine) if t['type'] == 'mgmt-lockdown'), {})
                    got = lockdown.confirm_sequence(db, host, kind, locked.get('ports') or '', name=plan['name'], actor=actor,
                                                    fw_too='FW-ROLLBACK armed' in res['output'])
                    if not got['confirmed']:
                        return                             # its timer takes it back (or lock-back already did): this plan did not finish
                    fw_done = True
                else:
                    from .steps_lockdown import LOCK_CONFIRM_SCRIPT
                    done = deploy.run(db, host, LOCK_CONFIRM_SCRIPT, [], kind='changes', ref=f'{plan["name"]}: confirm the lockdown', mode='apply', actor=actor, timeout=60)
                    if 'FW-ROLLBACK confirmed' not in (done.get('output') or ''):
                        return                             # its timer takes the table back: this plan did not finish
            if 'FW-ROLLBACK armed' in res['output'] and not fw_done:     # the second signed run: getting through at all is the proof
                from .steps_infra import CONFIRM_SCRIPT
                done = deploy.run(db, host, CONFIRM_SCRIPT, [], kind='changes', ref=f'{plan["name"]}: confirm', mode='apply', actor=actor, timeout=60)
                if 'FW-ROLLBACK confirmed' not in (done.get('output') or ''):
                    return                                 # the timer undoes the change: this plan did not finish
            if 'destructive, skipped' in res['output'] or ' not accepted: rerun with --accept ' in res['output'] or res.get('status') == 'incomplete':
                return                                     # steps were left undone: the plan has not run
            if script:                                     # what stays only once confirmed: no timer will take it back now
                mine = [t for t in plan['tasks'] if t['type'] not in CONTROLLER and (EXTRA.get(t['type']) or {}).get('on_confirmed')
                        and ((find_host(hs, t['host']) or {}).get('name') or t['host']) == host]
                for kind in dict.fromkeys(t['type'] for t in mine):
                    EXTRA[kind]['on_confirmed'](db, host, [t for t in mine if t['type'] == kind], res.get('output') or '')
            c = db.connect()
            try:
                deploy.mark_deployed(c, host, 'changes', str(plan_id), digest, {'name': plan['name'], 'hosts': order}, actor)
            finally:
                c.close()
        return hook
    # stopped halfway, a send starts again from nothing, and a data move or a disk import leaves a half-done copy
    long_run = {'timeout': receiving.LONG_RUN} if any(t['type'] in SEND_TYPES or (t['type'] in LONG_RUN and LONG_RUN[t['type']](t['params'])) for t in plan['tasks']) else {}
    carried = secretstore.items_data(db, conn, plan, mode)          # the secrets its steps name, on the runner's stdin, in an apply only

    def heard(host):
        """Steps that learn from what an apply printed on a host (EXTRA[type]['on_output'](db, host, tasks, output)), whatever
        the run's end: a step that did its work before a later one failed still did it."""
        mine = [t for t in plan['tasks'] if t['type'] not in CONTROLLER and (EXTRA.get(t['type']) or {}).get('on_output')
                and ((find_host(hs, t['host']) or {}).get('name') or t['host']) == host]
        if mode != 'apply' or not mine:
            return {}

        def hook(res):
            for kind in dict.fromkeys(t['type'] for t in mine):
                EXTRA[kind]['on_output'](db, host, [t for t in mine if t['type'] == kind], res.get('output') or '')
        done = mark(host) if plan_id else None
        return {'on_fail': hook, 'on_ok': (lambda res: (hook(res), done(res))) if done else hook}

    def item(r):
        if isinstance(r, dict):          # a step the controller carries out: its own run, recorded and audited as a script's is
            if mode == 'apply' and TYPES[r['type']].get('destructive') and not destructive:
                return {'host': r['host'],
                        'work': lambda c, out, t=r: (out.append(f'\n{title(t)}\n  skipped   destructive, skipped (enable destructive deploys to run)\n'), 0)[1],
                        'kind': 'changes', 'ref': plan['name'], 'mode': mode}
            return {'host': r['host'], 'work': lambda c, out, t=r: CONTROLLER[t['type']](db, c, plan, t, mode, actor, out), 'kind': 'changes', 'ref': plan['name'],
                    'mode': mode, **({'on_ok': mark(r['host'], script=False)} if mode == 'apply' and plan_id else {})}
        return {'host': r, 'script': text, 'args': args + (['--secrets-stdin'] if r in carried else []), 'kind': 'changes', 'ref': plan['name'],
                'mode': mode, **long_run, **carried.get(r, {}), **({'on_ok': mark(r)} if mode == 'apply' and plan_id else {}), **heard(r)}
    return [*before, *(item(r) for r in runs), *after]


def _allowed(hs: dict, t: dict, words: list[str], allows: dict | None) -> None:
    """What a step that installs something persistent (EXTRA[type]['allows'], a scheduled restore test) allows of classical key exchange,
    from the words its args_of gave, into allows ({(kind, item, host): destinations}, pqallow)."""
    fn = (EXTRA.get(t['type']) or {}).get('allows')
    got = fn(t, words) if fn and allows is not None and t.get('host') else None
    if got:
        h = find_host(hs, t['host'])
        allows[(got[0], got[1], h['name'] if h else t['host'])] = got[2]


def allows_of(conn: Conn, plan: dict) -> dict:
    """What the steps of a stored plan install allow of classical key exchange, for a script that is handed out another way than script()
    (its playbook): {(kind, item, host): destinations}."""
    plan, hs, out = normalize(plan), hosts(conn), {}
    for t in plan['tasks']:
        if t['type'] not in CONTROLLER and (EXTRA.get(t['type']) or {}).get('allows') and (EXTRA[t['type']] or {}).get('args_of'):
            _allowed(hs, t, EXTRA[t['type']]['args_of'](conn, t), out)
    return out


@site.stamped
def script(conn: Conn, plan: dict, owner: str | None = None, allows: dict | None = None) -> str:
    """owner: whose sends these are, when a schedule runs this plan and keeps its own keys. allows: when given, what the steps it installs
    allow of classical key exchange ({(kind, item, host): destinations}, pqallow), for the caller to record once a host has run it, or to
    merge when a stored plan's script is handed out. Writing it records nothing."""
    owner = owner or f'c{plan.get("id") or 0}'
    plan = normalize(plan)
    hs, chk = hosts(conn), check(conn, plan)
    q = shlex.quote
    calls, summary = [], []
    for i, (t, c) in enumerate(zip(plan['tasks'], chk['tasks']), 1):
        if t['type'] in CONTROLLER:
            summary.append(f'#   {i:>2}. [{t["host"]}] {title(t)}   (runs in the StorageForge controller, not in this script)')
            continue
        h = find_host(hs, t['host'])
        twin = _twin(plan['tasks'], i)
        if twin:
            calls.append(f'same {i} {q(host_slug(h["name"] if h else t["host"]))} {q(title(t))} {twin}')
            summary.append(f'#   {i:>2}. [{t["host"]}] {title(t)}   (the same as task {twin}: skipped)')
            continue
        args = [('1' if t['params'][a] else '') if isinstance(t['params'][a], bool) else
                mkfs_args(t['params']['fstype'], t['params'][a]) if a == 'mkfs' else t['params'][a] for a in ARGS[t['type']]]
        if t['type'] in SEND_TYPES:        # the receiving side: which send, and where. This host has its own id for that
            sid, address, port = receiving.script_args(step_send(conn, hs, t, owner))
            args += [sid, address, str(port)]
        if (EXTRA.get(t['type']) or {}).get('args_of'):
            more = EXTRA[t['type']]['args_of'](conn, t)
            args += more
            _allowed(hs, t, more, allows)
        calls.append(f'run {i} {q(host_slug(h["name"] if h else t["host"]))} {t["type"]} {q(title(t))} ' + ' '.join(q(a) for a in args))
        summary.append(f'#   {i:>2}. [{t["host"]}] {title(t)}' + ('   (destructive)' if TYPES[t['type']].get('destructive') else ''))
    problems = [f'#   task {x["task"]}: {it["level"].upper()}: {it["text"]}' for x in chk['tasks'] for it in x['items']
                if it['level'] in ('crit', 'warn')]
    return (CHANGE_HEAD.format(name=one_line(plan['name']), slug=slug(plan['name']),
                               date=now_text(), tasks=comments(summary, '#   (no tasks)'),
                               problems=comments(problems, '#   none'))
            + f'PLAN={q(slug(plan["name"]))}\n'
            + f'REQUIRED_ACCEPTS={q(",".join(sorted(str(x) for x in (plan.get("require_accept") or []))))}\n'
            + pqpolicy.shell_vars(conn)      # which destinations an ssh from the host may reach with classical key exchange too
            + CHANGE_BODY_1 + HELPERS + RECEIVE_KIT + SEND_KIT + CHANGE_BODY_2 + REMOTE
            + CHANGE_BODY_3.replace('@@FSTAB_ERRORS@@\n', FSTAB_ERRORS).replace('@DESTRUCTIVE@', '|'.join(k for k, v in EXTRA.items() if TYPES[k].get('destructive')) or 'zfs-pool') + ''.join(EXTRA_BASH)
            + '\n'.join(calls) + CHANGE_TAIL)


CHANGE_HEAD = r"""#!/usr/bin/env bash
# changes-{slug}.sh — StorageForge change plan "{name}", generated {date}.
#
# Tasks, in order:
{tasks}
#
# What StorageForge flagged from the index when this was generated:
{problems}
#
#   ./changes-{slug}.sh                       report: what is already so, what would change, what is blocked
#                                             (read-only; run it with sudo to see into folders your user can't read)
#   sudo ./changes-{slug}.sh --apply          make the changes, in order; stops at the first task that fails
#   sudo ./changes-{slug}.sh --apply --destructive   also partition, format, create pools and add devices to them
#   --task N     only task N            --host [user@]host   run on that machine instead
#
# Every task looks before it acts, so rerunning is safe. fstab is backed up before each edit and restored if
# findmnt --verify rejects the result. Only a step that says it deletes deletes: trashed paths go to .storageforge-trash/<date>/<their whole
# path> on the local drive with the most free space (SF_TRASH_HOME=/somewhere picks it instead), copied there from another drive.
set -euo pipefail

"""

CHANGE_BODY_1 = r"""
MODE=check; ONLY=; HOST=; DESTRUCTIVE=0; ACCEPTED=; ARGS=("$@")
while (($#)); do
  case $1 in
    --check|--report) MODE=check ;; --apply) MODE=apply ;; --destructive) DESTRUCTIVE=1 ;;
    --accept) ACCEPTED="${ACCEPTED:+$ACCEPTED,}${2:?--accept needs a risk id}"; shift ;;
    --task) ONLY=${2:?--task needs a number}; shift ;;
    --host) HOST=${2:?--host needs [user@]host}; shift ;;
    --forward-agent) FWD_AGENT=1 ;;
    --secrets-stdin) SECRETS_STDIN=1 ;;   # a signed run: the secrets its steps name follow on stdin (secretstore.py)
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done
"""

CHANGE_BODY_2 = r"""
PROBLEMS=0; STOPPED=0; CUR_DESTRUCTIVE=0
host_slug() { local n=${1%%.*}; n=$(tr 'A-Z' 'a-z' <<<"$n" | tr -cd 'a-z0-9_-'); echo "${n:-unknown}"; }
"""

CHANGE_BODY_3 = r"""
ME=$(host_slug "$(uname -n)")
APPLY=0; [[ $MODE == apply ]] && APPLY=1
if ((APPLY)) && [[ $EUID -ne 0 ]]; then echo "--apply needs root: sudo $0 ${ARGS[*]}" >&2; exit 1; fi
STAMP=$(date +%Y%m%d-%H%M%S); TODAY=$(date +%F)
STATE=/var/lib/storageforge/changes/$PLAN
if ((APPLY)); then
  exec 9>"/run/lock/sf-changes-$PLAN.lock" 2>/dev/null || { mkdir -p /var/lib/storageforge/locks; exec 9>"/var/lib/storageforge/locks/sf-changes-$PLAN.lock"; }
  flock -n 9 || { echo "another run of this plan is in progress" >&2; exit 1; }
  export LVM_SUPPRESS_FD_WARNINGS=1   # LVM complains about the lock on every command
  mkdir -p /var/log/storageforge; LOG=/var/log/storageforge/changes-$PLAN-$STAMP.log
  exec > >(tee -a "$LOG") 2>&1; echo "log: $LOG"
fi

# act DESCRIPTION: report it (check), refuse it (destructive without --destructive or unaccepted clone risk), or announce it and go on
act() {
  if ((!APPLY)); then missing "would: $*"; return 1; fi
  if ((CUR_DESTRUCTIVE)) && [[ -n ${REQUIRED_ACCEPTS:-} ]]; then
    local _req
    IFS=, read -ra _reqs <<<"$REQUIRED_ACCEPTS"
    for _req in "${_reqs[@]}"; do
      [[ -n $_req && ",$ACCEPTED," != *",$_req,"* ]] && { missing "risk $_req not accepted: rerun with --accept $_req"; return 1; }
    done
  fi
  if ((CUR_DESTRUCTIVE && !DESTRUCTIVE)); then missing "destructive, skipped: $* (rerun with --apply --destructive)"; return 1; fi
  doing "$*"
}
# to stderr: a step that sends the output of a command it tries to /dev/null must still show why it failed
try() { "$@" || { conflict "failed: $*" >&2; return 1; }; }
# later MSG: something a task needs is not there yet. --apply: a conflict. The report can't know whether an earlier
# task in this plan creates it, so it says so instead of failing
later() { if ((APPLY)); then conflict "$*"; else missing "after the tasks before it: $*"; fi; }
need() { command -v "$1" >/dev/null && return 0
  # a report: an earlier step of the plan installs it (a copy installs the tools its storage steps run)
  if ((!APPLY)) && [[ " ${PLANNED_TOOLS:-} " == *" ${2:-$1} "* ]]; then later "$1 is installed by an earlier step (package ${2:-$1})"; return 1; fi
  conflict "$1 is not installed (package ${2:-$1})"; return 1; }
esc() { local s=${1// /\\040}; printf '%s' "${s//$'\t'/\\011}"; }
# Mount points from the kernel's table. mountpoint(1) and stat look at the path, which never returns on a network mount whose server is
# gone (the owner's /mnt/net/data01-tr01, 2026-12-15: a report sat at its unmount task for good): these read /proc/self/mountinfo only.
# The kernel lists mount points by their real path: the parent is resolved as mountpoint(1) did (/mnt -> /var/mnt on Fedora Atomic), the last
# part is not, since a dead mount hangs any look at it.
real_path() { local t=${1%/} d; t=${t:-/}
  if [[ $t != / && $t == /* ]]; then d=$(cd -P -- "${t%/*}/" 2>/dev/null && pwd -P) && t="${d%/}/${t##*/}"; fi
  printf '%s' "$t"; }
mi_esc() { local t; t=$(real_path "$1")
  t=${t//\\/\\134}; t=${t// /\\040}; t=${t//$'\t'/\\011}; printf '%s' "${t//$'\n'/\\012}"; }
mounted() { SF_T="$(mi_esc "$1")" awk '$5 == ENVIRON["SF_T"] { f = 1; exit } END { exit !f }' "${SF_MOUNTINFO:-/proc/self/mountinfo}"; }
# Mounted by something other than an automount's trap: systemd's x-systemd.automount keeps an autofs mount at the path, the real one on top
mounted_real() { SF_T="$(mi_esc "$1")" awk '$5 == ENVIRON["SF_T"] { for (i = 7; i < NF && $i != "-"; i++); if ($(i + 1) != "autofs") f = 1 } END { exit !f }' "${SF_MOUNTINFO:-/proc/self/mountinfo}"; }
# The systemd automount unit of a path, named as systemd names it (after the real path): automount_of prints it when it is active, so it
# mounts the path again on its next use; automount_own prints where its unit file is when that is enabled and a file of its own (not made
# from fstab, not a transient one), so it starts again at boot
automount_unit() { command -v systemctl >/dev/null 2>&1 && command -v systemd-escape >/dev/null 2>&1 || return 0
  systemd-escape -p --suffix=automount -- "$(real_path "$1")" 2>/dev/null || true; }
automount_of() { local u; u=$(automount_unit "$1"); [[ -n $u ]] || return 0
  systemctl is-active --quiet -- "$u" 2>/dev/null && printf '%s' "$u"; return 0; }
automount_own() { local u where; u=$(automount_unit "$1"); [[ -n $u ]] || return 0
  [[ $(systemctl is-enabled -- "$u" 2>/dev/null) == enabled ]] || return 0
  where=$(systemctl show -p FragmentPath --value -- "$u" 2>/dev/null) || return 0
  case $where in ''|/run/systemd/generator*|/run/systemd/transient*) ;; *) printf '%s' "$where" ;; esac; return 0; }
mount_fs() { SF_T="$(mi_esc "$1")" awk '$5 == ENVIRON["SF_T"] { for (i = 7; i < NF && $i != "-"; i++); fs = $(i + 1) } END { print fs }' "${SF_MOUNTINFO:-/proc/self/mountinfo}"; }
# What is mounted below a path, from the kernel's table under its real path: findmnt -r writes a space as \x20, and lists real paths,
# so matching the path as given missed both. umount -l takes those along, so they are never left to it
mounts_inside() { SF_T="$(mi_esc "$1")" awk 'index($5, ENVIRON["SF_T"] "/") == 1 { gsub(/\\040/, " ", $5); print $5 }' "${SF_MOUNTINFO:-/proc/self/mountinfo}" | paste -sd' ' -; }
# What holds a mount open, one line each: the processes with their folder, root, program, a file or a mapped file in it, from the
# links in /proc, which name the path without looking at it (readlink; a stat would hang on a dead server). Then those stuck on any
# network server (D state, waiting in rpc or nfs/cifs/fuse): a process stuck in a stat of the path holds it with no file open in
# it, and the kernel does not say which mount it waits on. Run through in_time: reading a stuck process's maps can wait too
holders() { set +e; local r proc=${SF_PROC:-/proc} p pid l seen=' ' links
  r=$(real_path "$1")
  holder() { local p=$proc/$1 k v rest st= uid= cmd who stuck=
    while read -r k v rest; do case $k in State:) st=$v ;; Uid:) uid=$v ;; esac; done 2>/dev/null <"$p/status"
    # one line each, of a length that fits one: a sh -c with a script in it has newlines, and a cmdline may be pages long
    cmd=$(tr '\0\n\t' '   ' 2>/dev/null <"$p/cmdline"); cmd=${cmd% }; ((${#cmd} <= 200)) || cmd="${cmd:0:200}..."
    [[ -n $cmd ]] || cmd="[$(tr -d '\n' 2>/dev/null <"$p/comm")]"
    who=$(id -nu "$uid" 2>/dev/null) || who=$uid; [[ $st == D ]] && stuck=', stuck (D state)'
    printf 'pid %s %s: %s%s%s\n' "$1" "${who:-?}" "$cmd" "$stuck" "${2:+, $2}"; seen+="$1 "; }
  for p in "$proc"/[0-9]*; do
    pid=${p##*/}
    # GNU readlink takes them all at once; busybox's takes one, and says nothing on stdout when given more
    links=$(readlink -- "$p/cwd" "$p/root" "$p/exe" "$p"/fd/* 2>/dev/null)
    [[ -n $links ]] || links=$(for l in "$p/cwd" "$p/root" "$p/exe" "$p"/fd/*; do readlink -- "$l" 2>/dev/null; done)
    while IFS= read -r l; do [[ $l == "$r" || $l == "$r"/* ]] && { holder "$pid"; break; }; done <<<"$links"
  done
  for pid in $(SF_R="$r" awk '{ s = $0; for (i = 1; i <= 5; i++) sub(/^[^ ]+ +/, "", s) }
                              s == ENVIRON["SF_R"] || index(s, ENVIRON["SF_R"] "/") == 1 { n = split(FILENAME, a, "/"); print a[n - 1] }' \
                 "$proc"/[0-9]*/maps 2>/dev/null | sort -un); do
    [[ $seen == *" $pid "* ]] || holder "$pid"
  done
  for pid in $(awk '{ s = $0; sub(/.*\) /, "", s); split(s, f, " ") } f[1] == "D" { n = split(FILENAME, a, "/"); print a[n - 1] }' "$proc"/[0-9]*/stat 2>/dev/null); do
    [[ $seen == *" $pid "* ]] && continue
    l=; read -r l 2>/dev/null <"$proc/$pid/wchan" || true
    [[ $l == *rpc* || $l == *nfs* || $l == *cifs* || $l == *smb* || $l == *fuse* || $l == request_wait_answer ]] && holder "$pid" "waiting on a network server, maybe this one"
  done; return 0
}
# the first ten as info lines, the rest counted
show_holders() { local out rc=0 n=0 line
  out=$(in_time "${SF_PROBE_WAIT:-10}" holders "$1") || rc=$?
  if [[ -z $out ]] && ((rc)); then info "  (reading /proc did not finish in ${SF_PROBE_WAIT:-10} s)"; return 0; fi
  if [[ -z $out ]]; then info "  no process has a file or folder open in it (one stuck looking at it holds it too)"; return 0; fi
  while IFS= read -r line; do ((++n <= 10)) && info "  $line"; done <<<"$out"
  ((n <= 10)) || info "  and $((n - 10)) more"
  ((rc == 0)) || info "  (reading /proc did not finish in ${SF_PROBE_WAIT:-10} s: there may be more)"
  return 0
}
# Whether the server of a network mount answers. stat -f asks it (statfs is not cached), given SF_PROBE_WAIT (10) s, then killed. A slow
# one is not a gone one: on a slow link full of a live writer's WRITEs statfs waits behind them, so a stat that does not return is only
# taken for gone when the server's port takes no connection either (nfs 2049, smb 445, or the port= of the mount). Where that cannot be
# asked (another filesystem, no temp file, no /dev/tcp), it answers: the safe side. --apply only: unmount_now runs after act, so a report
# never looks
server_answers() { local fs src opts host port rc
  in_time "${SF_PROBE_WAIT:-10}" stat -f -- "$1" >/dev/null; (($? == 124)) || return 0
  read -r fs src opts < <(SF_T="$(mi_esc "$1")" awk '$5 == ENVIRON["SF_T"] { for (i = 7; i < NF && $i != "-"; i++); l = $(i + 1) " " $(i + 2) " " $(i + 3) } END { print l }' "${SF_MOUNTINFO:-/proc/self/mountinfo}")
  case $fs in
    nfs|nfs4) host=${src%%:/*}; host=${host#[}; host=${host%]}; port=2049 ;;
    cifs|smb3) host=${src#//}; host=${host%%/*}; port=445 ;;
    *) return 0 ;;
  esac
  [[ ,$opts, =~ ,port=([1-9][0-9]*), ]] && port=${BASH_REMATCH[1]}
  [[ -n $host && $host != "$src" ]] || return 0
  tcp_open "$host" "$port"; rc=$?
  ((rc == 0 || rc == 125))            # connected, or could not even ask
}
# tcp_open HOST PORT: 0 when it takes a connection; bounded as the stat, and run with nothing of ours open
tcp_open() { in_time "${SF_PROBE_WAIT:-10}" "${BASH:-bash}" -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$1" "$2" >/dev/null; }
# Unmount. A network mount whose umount is still waiting after 30 s (its server gone) is detached instead. One that refuses (busy) is a
# problem, and never detached while its server answers: whoever holds it may still write to it. When its server does not answer either,
# it is gone and nothing more can reach it: what holds it stays stuck until a reboot, and only a lazy detach lets the run go on. Lazy
# only (no -f): -f cuts off the I/O still queued for the server, which a server that is only slow would have taken
unmount_now() { local tgt=$1 fs pid i
  fs=$(mount_fs "$tgt")
  case $fs in nfs|nfs4|cifs|smb3|9p|ceph|glusterfs|fuse.glusterfs|fuse.sshfs|fuse.rclone|davfs|fuse.davfs2) ;; *) try umount -- "$tgt"; return ;; esac
  # nothing of ours held open, the plan's lock (fd 9) included: one that never returns must not hold the run or the next one
  umount -c -- "$tgt" >/dev/null 2>&1 </dev/null 9>&- & pid=$!
  for ((i = 0; i < ${SF_UMOUNT_WAIT:-30}; i++)); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
  if ! kill -0 "$pid" 2>/dev/null; then              # it answered: done, or refused and says why
    wait "$pid" 2>/dev/null && return 0
    mounted_real "$tgt" || return 0
    if server_answers "$tgt"; then
      try umount -c -- "$tgt" && return 0
      info "something uses $tgt: stop it, then rerun. What holds it:"; show_holders "$tgt"; return 1
    fi
    i=$(mounts_inside "$tgt")       # a lazy detach takes them along, and nothing would show they are still mounted
    if [[ -n $i ]]; then conflict "$tgt is in use, its server does not answer, and it has mounts inside it ($i): unmount those first, then rerun"; return 1; fi
    info "$tgt ($fs) is in use and its server does not answer (no statfs reply in ${SF_PROBE_WAIT:-10} s, no connection to it): it is gone, nothing more can be written to it, so it is detached lazily (umount -l, without -f: what is still waiting to be written is not cut off). What holds it stays stuck until the server is back or a reboot:"
    show_holders "$tgt"
    try umount -l -c -- "$tgt"; return
  fi
  mounted_real "$tgt" || return 0
  info "$tgt ($fs) did not answer in ${SF_UMOUNT_WAIT:-30} s, its server gone: detaching it (umount -f -l)"
  try umount -f -l -c -- "$tgt"
}
# the escaped path goes in through the environment: awk -v would turn the \040 back into a space and match nothing
fstab_line() { SF_T="$(esc "$1")" awk '!/^[[:space:]]*#/ && $2 == ENVIRON["SF_T"]' /etc/fstab; }
@@FSTAB_ERRORS@@
# The run's first backup stays as /etc/fstab.storageforge-STAMP. A rejected edit puts back only the copy taken just before it, so
# an earlier edit of this run that passed is kept, and only errors the edit added reject it: findmnt's complaints about lines that
# were already there are reported and left alone.
fstab_backup() { FSTAB_BAK=/etc/fstab.storageforge-$STAMP; [[ -e $FSTAB_BAK ]] || cp -a /etc/fstab "$FSTAB_BAK"
  FSTAB_PREV=$(mktemp); cp -a /etc/fstab "$FSTAB_PREV"; FSTAB_ERRS=$(fstab_errors); }
# fstab_verify [comment]: comment, the edit only made lines comments. When a mount that does not answer keeps findmnt from checking
# even the other lines, such an edit is kept (it cannot add an error); any other is put back, as findmnt could not pass it
fstab_verify() { local line
  fstab_judge "$FSTAB_PREV" "$FSTAB_ERRS"
  if [[ $FSTAB_CHECK == none ]]; then
    if [[ ${1:-} == comment ]]; then
      rm -f "$FSTAB_PREV"
      info "/etc/fstab could not be checked: findmnt --verify did not finish in ${SF_VERIFY_WAIT:-20} s, a mount in it does not answer. The edit only comments a line out, which adds no error: kept"
      reload_systemd 2>/dev/null || true; return 0
    fi
    cat "$FSTAB_PREV" >/etc/fstab; rm -f "$FSTAB_PREV"
    conflict "findmnt --verify did not finish in ${SF_VERIFY_WAIT:-20} s, a mount in /etc/fstab does not answer: the edit could not be checked, so /etc/fstab was put back as it was before this step (the run's first backup is $FSTAB_BAK). Unmount what does not answer, then rerun"
    return 1
  fi
  [[ $FSTAB_CHECK == full ]] || info "findmnt --verify did not finish in ${SF_VERIFY_WAIT:-20} s, a mount in /etc/fstab does not answer: the lines of what is mounted from the network were left out of the check"
  if [[ -n $FSTAB_ADDED ]]; then
    cat "$FSTAB_PREV" >/etc/fstab; rm -f "$FSTAB_PREV"
    conflict "findmnt --verify rejected the edited /etc/fstab, so it was put back as it was before this step (the run's first backup is $FSTAB_BAK):"
    while IFS= read -r line; do info "  $line"; done <<<"$FSTAB_ADDED"
    return 1
  fi
  rm -f "$FSTAB_PREV"
  if [[ -n $FSTAB_BEFORE ]]; then
    info "findmnt --verify already complained about other lines of /etc/fstab (left alone):"
    while IFS= read -r line; do info "  $line"; done <<<"$FSTAB_BEFORE"
  fi
  reload_systemd 2>/dev/null || true; return 0
}
fs_top() { # path -> the top folder of its filesystem or btrfs subvolume (where a rename stays a rename)
  local d; d=$(cd "$(dirname "$1")" && pwd -P)
  while [[ $d != / && $(stat -c %d "$(dirname "$d")") == $(stat -c %d "$d") ]]; do d=$(dirname "$d"); done
  printf '%s' "$d"
}
devs_guard() { # wipe-allowed devices... -> 0 if each is free and, unless allowed, holds no filesystem
  local wipe=$1 d have; shift
  for d in "$@"; do
    dev_guard "$d" || return 1
    have=$(blkid -p -o value -s TYPE -- "$d" 2>/dev/null || true)
    [[ -z $have || $wipe == 1 ]] || { conflict "$d holds $have; the plan does not allow overwriting it"; return 1; }
  done
}
dev_guard() { # device -> 0 if nothing on it is mounted, swapped on, or part of RAID/LVM/LUKS
  if [[ ! -b $1 ]]; then    # a report does not make the partitions earlier tasks would, so it cannot see them
    [[ " ${PLANNED_PARTS:-} " == *" $1 "* ]] && ((!APPLY)) && { later "$1 is made by an earlier task"; return 1; }
    conflict "$1 is not a block device on $(uname -n)"; return 1
  fi
  local used; used=$(lsblk -nro MOUNTPOINT "$1" | grep . | paste -sd' ' -) || true
  [[ -z $used ]] || { conflict "$1 is in use: $used"; return 1; }
  if lsblk -nro TYPE "$1" | tail -n +2 | grep -E 'raid|lvm|crypt' >/dev/null; then conflict "$1 holds RAID, LVM or LUKS volumes"; return 1; fi
}
part_of() { if [[ $1 =~ [0-9]$ ]]; then printf '%sp%s' "$1" "$2"; else printf '%s%s' "$1" "$2"; fi; }
mkfs_dev() { # device fstype label [format options, as words]
  local more=(); read -ra more <<<"${4:-}"
  case $2 in
    ext4) need mkfs.ext4 e2fsprogs && mkfs.ext4 -q -F ${3:+-L "$3"} ${more[@]+"${more[@]}"} "$1" ;;
    xfs) need mkfs.xfs xfsprogs && mkfs.xfs -q -f ${3:+-L "$3"} ${more[@]+"${more[@]}"} "$1" ;;
    btrfs) need mkfs.btrfs btrfs-progs && mkfs.btrfs -q -f ${3:+-L "$3"} ${more[@]+"${more[@]}"} "$1" ;;
    vfat) need mkfs.vfat dosfstools && mkfs.vfat ${3:+-n "$3"} ${more[@]+"${more[@]}"} "$1" >/dev/null ;;
    exfat) need mkfs.exfat exfatprogs && mkfs.exfat ${3:+-L "$3"} ${more[@]+"${more[@]}"} "$1" >/dev/null ;;
  esac
}
owner_mode() { # path owner group mode recursive
  local p=$1 o=$2 g=$3 m=$4 r=$5
  [[ -e $p ]] || return 0
  # chown and chmod follow a link at the path itself: it would hand its target (/etc/shadow, say) to the new owner
  [[ -L $p ]] && { conflict "$p is a symbolic link: give the folder it points to instead"; return 1; }
  if [[ -n $o || -n $g ]]; then
    [[ -z $o ]] || id -u -- "$o" >/dev/null 2>&1 || { conflict "there is no user $o here"; return 1; }
    [[ -z $g ]] || getent group "$g" >/dev/null || { conflict "there is no group $g here"; return 1; }
    # Only what was asked: an empty owner or group stays as each file has it (chown alice, chown :staff), never
    # the group or owner of the top folder spread over everything inside.
    local want=$o${g:+:$g} off= q=() depth=(-maxdepth 0)
    [[ -n $o ]] && q+=(! -user "$o")
    [[ -n $g ]] && { [[ -n $o ]] && q+=(-o); q+=(! -group "$g"); }
    [[ $r == 1 ]] && depth=()
    off=$(find "$p" ${depth[@]+"${depth[@]}"} \( "${q[@]}" \) -print -quit 2>/dev/null)
    if [[ -z $off ]]; then ok "owner $want"; elif act "chown ${r:+-R }$want $p"; then try chown ${r:+-R} -- "$want" "$p" && ok "owner $want"; fi
  fi
  if [[ -n $m ]]; then
    if (( 8#$(stat -c %a "$p") == 8#$m )); then ok "mode $m"; elif act "chmod $m $p"; then try chmod -- "$m" "$p" && ok "mode $m"; fi
  fi
}

t_dir() { local p=$1
  if [[ -d $p ]]; then ok "$p exists"
  elif [[ -e $p ]]; then conflict "$p exists and is not a folder"; return 0
  elif act "mkdir -p $p"; then try mkdir -p -- "$p" && ok "created $p"; fi
  owner_mode "$p" "$2" "$3" "$4" ''
}
t_rename() { local s=$1 d=$2
  if [[ ! -e $s && ( -e $d || -L $d ) ]]; then ok "already at $d"; return 0; fi
  [[ -e $s || -L $s ]] || { later "$s must exist"; return 0; }
  [[ -e $d || -L $d ]] && { conflict "$d already exists"; return 0; }
  mounted "$s" && { conflict "$s is a mount point"; return 0; }
  [[ -d $(dirname "$d") ]] || { later "$(dirname "$d") must exist"; return 0; }
  [[ $(stat -c %d "$(dirname "$s")") == $(stat -c %d "$(dirname "$d")") ]] ||
    { conflict "$d is on another filesystem or btrfs subvolume: mv would copy every byte; use a Moves step"; return 0; }
  act "mv $s -> $d" && try mv -T -- "$s" "$d" && ok "renamed"
}
trash_home() { # -> the top of the local filesystem with the most free space: the one trash of this host, picked once a run
  # SF_TRASH_HOME names it instead. Local filesystems only, written to, not the boot or EFI partition and not a container store
  if [[ -z ${TRASH_HOME:-} ]]; then
    if [[ -n ${SF_TRASH_HOME:-} ]]; then TRASH_HOME=${SF_TRASH_HOME%/}
    else
      TRASH_HOME=$(df -P -B1 -l -x tmpfs -x devtmpfs -x squashfs -x overlay -x vfat -x efivarfs -x iso9660 -x ramfs 2>/dev/null |
        awk 'NR > 1 && $6 !~ /^\/(boot|efi|snap|run|dev|proc|sys)(\/|$)/ && $6 !~ /^\/var\/lib\/(docker|containers)(\/|$)/ { print $4 "\t" $6 }' |
        while IFS=$'\t' read -r avail mnt; do
          if [[ -w $mnt ]] && ! grep -qE '(^|,)ro(,|$)' < <(findmnt -rn -o OPTIONS --target "$mnt"); then printf '%s\t%s\n' "$avail" "$mnt"; fi
        done | sort -rn | head -n 1 | cut -f2) || true
      [[ -n $TRASH_HOME ]] || TRASH_HOME=$(fs_top /.)
    fi
    TRASH_HOME=${TRASH_HOME%/}
  fi
  printf '%s' "$TRASH_HOME"
}
t_trash() { local p=$1 top rel dest up=$1 rest= d home abs need free
  # here: the trash of the path's own filesystem, for a caller that must not copy (a folder just turned into a subvolume)
  if [[ ${2:-} == here && -e $p ]]; then home=$(fs_top "$p"); else home=$(trash_home); fi
  if [[ ! -e $p && ! -L $p ]]; then
    # Already trashed means: this very path, under some date of the trash. The central trash keeps the whole path; one made by an
    # older script is at the top of the path's own filesystem. The folder it was in may be gone too, so go up to one that is there.
    while [[ ! -d $up && $up == /?* ]]; do rest=/${up##*/}$rest; up=${up%/*}; up=${up:-/}; done
    if [[ -d $up ]]; then
      abs=$(cd "$up" && pwd -P)$rest; top=$(fs_top "$up/."); rel=${abs#"$top"/}
      for d in "$home"/.storageforge-trash/*/; do
        if [[ -e $d${abs#/} || -L $d${abs#/} ]]; then ok "$p is already in the trash: $d${abs#/}"; return 0; fi
      done
      for d in "$top"/.storageforge-trash/*/; do
        if [[ -e $d$rel || -L $d$rel ]]; then ok "$p is already in the trash: $d$rel"; return 0; fi
      done
    fi
    later "$p must exist"; return 0
  fi
  mounted "$p" && { conflict "$p is a mount point"; return 0; }
  abs=$(cd "$(dirname "$p")" && pwd -P)/${p##*/}
  # a filesystem mounted inside it would be copied and emptied with it when the trash is on another drive
  if [[ -d $p && ! -L $p ]] && findmnt -rn -o TARGET | awk -v a="$abs/" 'index($0 "/", a) == 1 { f = 1 } END { exit !f }'; then
    conflict "a filesystem is mounted inside $p: unmount it first"; return 0
  fi
  dest="$home/.storageforge-trash/$TODAY/${abs#/}"
  [[ -e $dest ]] && dest="$dest.$STAMP"
  if [[ $(stat -c %d "$(dirname "$abs")") == $(stat -c %d "$home") ]]; then
    act "mv $p -> $dest" || return 0
  else
    # another drive: mv copies every byte, then removes the original only once the copy is whole
    need=$(du -s -B1 -- "$p" 2>/dev/null | cut -f1); free=$(df -P -B1 -- "$home" | awk 'NR == 2 { print $4 }')
    if [[ -n $need && -n $free ]] && (( need + 1073741824 > free )); then
      conflict "$p takes $need bytes and the trash on $home has $free free: not moved"; return 0
    fi
    act "copy $p to the trash on $home ($need bytes), then remove it here: $dest" || return 0
  fi
  mkdir -p "$(dirname "$dest")" && chmod 700 "$home/.storageforge-trash"
  try mv -T -- "$p" "$dest" && ok "in the trash: $dest"
}
t_symlink() { local l=$1 t=$2
  if [[ -L $l ]]; then
    if [[ $(readlink -- "$l") == "$t" ]]; then ok "$l -> $t"; else conflict "$l points to $(readlink -- "$l"), not $t"; fi; return 0
  fi
  [[ -e $l ]] && { conflict "$l exists and is not a link"; return 0; }
  [[ -e $t ]] || info "$t does not exist yet: the link dangles until it does"
  act "ln -s $t $l" && { mkdir -p -- "$(dirname "$l")"; try ln -s -- "$t" "$l" && ok "linked"; }
}
t_perms() { [[ -e $1 ]] || { later "$1 must exist"; return 0; }; owner_mode "$@"; }
t_subvolume() { local p=$1
  need btrfs btrfs-progs || return 0
  if btrfs subvolume show -- "$p" >/dev/null 2>&1; then ok "subvolume $p exists"
  elif [[ -e $p ]]; then conflict "$p exists and is not a subvolume"; return 0
  else
    local par; par=$(dirname "$p"); while [[ ! -d $par ]]; do par=$(dirname "$par"); done
    if [[ $(stat -f -c %T "$par") != btrfs ]]; then
      local m; for m in ${PLANNED_MOUNTS:-}; do     # a report: the btrfs it goes on is mounted by an earlier task
        [[ ${m##*:} == btrfs && $p == "${m%:*}"/* ]] && ((!APPLY)) && { later "${m%:*} is mounted by an earlier task"; return 0; }
      done
      conflict "$par is not on btrfs"; return 0
    fi
    act "btrfs subvolume create $p" && { mkdir -p -- "$(dirname "$p")"; try btrfs subvolume create -- "$p" >/dev/null && ok "created"; } || return 0
  fi
  if [[ $2 == 1 && -d $p ]]; then
    if lsattr -d -- "$p" 2>/dev/null | cut -d' ' -f1 | grep C >/dev/null; then ok "no copy-on-write"
    elif act "chattr +C $p"; then try chattr +C -- "$p" && ok "no copy-on-write (for new files)"; fi
  fi
}
t_snapshot() { local s=$1 d=$2
  need btrfs btrfs-progs || return 0
  if btrfs subvolume show -- "$d" >/dev/null 2>&1; then ok "snapshot $d exists"; return 0; fi
  [[ -e $d ]] && { conflict "$d exists"; return 0; }
  btrfs subvolume show -- "$s" >/dev/null 2>&1 || { later "$s must be a btrfs subvolume"; return 0; }
  act "btrfs subvolume snapshot ${3:+-r }$s $d" &&
    { mkdir -p -- "$(dirname "$d")"; try btrfs subvolume snapshot ${3:+-r} -- "$s" "$d" >/dev/null && ok "snapshot taken"; }
}
t_to_subvolume() { local p=$1 new old a b
  need btrfs btrfs-progs || return 0
  if btrfs subvolume show -- "$p" >/dev/null 2>&1; then ok "$p is a subvolume"; return 0; fi
  [[ -d $p ]] || { later "$p must be a folder"; return 0; }
  mounted "$p" && { conflict "$p is a mount point"; return 0; }
  [[ $(stat -f -c %T "$p") == btrfs ]] || { conflict "$p is not on btrfs"; return 0; }
  act "turn $p into a subvolume (reflink copy, swap, original to the trash)" || return 0
  new="$p.sf-subvol-$STAMP"; old="$p.sf-folder-$STAMP"
  try btrfs subvolume create -- "$new" >/dev/null || return 0
  chown --reference="$p" -- "$new"; chmod --reference="$p" -- "$new"
  try cp -a --reflink=always -- "$p/." "$new/" || { conflict "left $new for you to inspect; $p is untouched"; return 0; }
  a=$(find "$p" | wc -l); b=$(find "$new" | wc -l)
  [[ $a == "$b" ]] || { conflict "the copy has $b entries, the folder $a: left $new for you to inspect; $p is untouched"; return 0; }
  try mv -T -- "$p" "$old" && try mv -T -- "$new" "$p" || return 0
  ok "$p is now a subvolume"
  t_trash "$old" here
}
t_btrfs_add() { local dev=$1 tgt=$2
  need btrfs btrfs-progs || return 0
  if btrfs filesystem show -- "$tgt" 2>/dev/null | grep -E " path $dev\$" >/dev/null; then ok "$dev is in the pool"; return 0; fi
  [[ $(mount_fs "$tgt") == btrfs ]] || { later "$tgt must be a mounted btrfs filesystem"; return 0; }
  dev_guard "$dev" || return 0
  local have; have=$(blkid -p -o value -s TYPE -- "$dev" 2>/dev/null || true)
  [[ -n $have && $3 != 1 ]] && { conflict "$dev holds $have; the plan doesn't allow overwriting it"; return 0; }
  act "btrfs device add $dev $tgt" && try btrfs device add ${3:+-f} -- "$dev" "$tgt" &&
    { ok "added"; info "existing data stays where it is until a balance spreads it"; }
}
btrfs_room() { # devices with unallocated room for a new chunk, or -1 when btrfs can't say
  btrfs device usage -b -- "$1" 2>/dev/null | awk '/Device size:/ {size = $NF} /Unallocated:/ {seen = 1; want = size / 10; if (want < 268435456) want = 268435456; if (want > 1073741824) want = 1073741824; if ($NF + 0 >= want) n++} END {print seen ? n + 0 : -1}'
}
profile_devices() { case $1 in raid1c4|raid10) echo 4 ;; raid1c3|raid6) echo 3 ;; raid1|raid5) echo 2 ;; *) echo 1 ;; esac; }
t_btrfs_balance() { local tgt=$1 d=$2 m=$3 cd cm room u need nd
  need btrfs btrfs-progs || return 0
  cd=$(btrfs filesystem df -- "$tgt" 2>/dev/null | awk -F'[ ,:]+' '/^Data/ {print tolower($2)}' | paste -sd+ -)   # raid1+single: part way through a conversion
  cm=$(btrfs filesystem df -- "$tgt" 2>/dev/null | awk -F'[ ,:]+' '/^Metadata/ {print tolower($2)}' | paste -sd+ -)   # raid1+single: part way through a conversion
  if [[ $cd == "$d" && $cm == "$m" ]]; then ok "$tgt is $d/$m"; return 0; fi
  if btrfs balance status -- "$tgt" 2>/dev/null | grep running >/dev/null; then ok "a balance is running on $tgt"; return 0; fi
  need=$(profile_devices "$d"); nd=$(profile_devices "$m"); ((nd > need)) && need=$nd
  # Converting writes new chunks first. With nowhere to put them the kernel can abort the transaction, and the filesystem goes read-only
  room=$(btrfs_room "$tgt") || true
  if ((room >= 0 && room < need)); then
    act "reclaim half-empty chunks on $tgt: a conversion needs room on $need device(s), and $room have it" || return 0
    for u in 0 10 25 50; do
      btrfs balance start -dusage="$u" -- "$tgt" >/dev/null 2>&1 || true
      room=$(btrfs_room "$tgt") || true; ((room >= need)) && break
    done
    if ((room < need)); then conflict "not converted: only $room device(s) of $tgt have unallocated room after reclaiming, and $d/$m needs $need. Free some space or add a device"; return 1; fi
  fi
  act "btrfs balance start --bg -dconvert=$d -mconvert=$m $tgt (now ${cd:-?}/${cm:-?})" &&
    try btrfs balance start --bg -dconvert="$d" -mconvert="$m" -- "$tgt" >/dev/null && ok "started: btrfs balance status $tgt"
}
t_scrub() { local tgt=$1
  need btrfs btrfs-progs || return 0
  if btrfs scrub status -- "$tgt" 2>/dev/null | grep -i 'running' >/dev/null; then ok "a scrub is running"; return 0; fi
  if [[ -e $STATE/scrub-${tgt//\//_} ]]; then ok "started $(cat "$STATE/scrub-${tgt//\//_}"): btrfs scrub status $tgt"; return 0; fi
  act "btrfs scrub start $tgt" && try btrfs scrub start -- "$tgt" >/dev/null &&
    { mkdir -p "$STATE"; date '+%F %T' >"$STATE/scrub-${tgt//\//_}"; ok "started: btrfs scrub status $tgt"; }
}
t_btrfs_reclaim() { local tgt=$1 d=${2:-50} m=${3:-30} mark=$STATE/reclaim-${1//\//_}
  need btrfs btrfs-progs || return 0
  [[ $(mount_fs "$tgt") == btrfs ]] || { later "$tgt must be a mounted btrfs filesystem"; return 0; }
  if btrfs balance status -- "$tgt" 2>/dev/null | grep running >/dev/null; then ok "a balance is running on $tgt"; return 0; fi
  if [[ -e $mark ]]; then ok "started $(cat "$mark"): btrfs balance status $tgt"; return 0; fi
  act "btrfs balance start --bg -dusage=$d -musage=$m $tgt" && try btrfs balance start --bg -dusage="$d" -musage="$m" -- "$tgt" >/dev/null &&
    { mkdir -p "$STATE"; date '+%F %T' >"$mark"; ok "started: btrfs balance status $tgt"; }
}
t_btrfs_replace() { local tgt=$1 old=$2 dev=$3
  need btrfs btrfs-progs || return 0
  [[ $(mount_fs "$tgt") == btrfs ]] || { later "$tgt must be a mounted btrfs filesystem"; return 0; }
  if btrfs replace status -1 -- "$tgt" 2>/dev/null | grep '% done' >/dev/null; then ok "a replace is running: btrfs replace status $tgt"; return 0; fi
  if btrfs filesystem show -- "$tgt" 2>/dev/null | grep -E " path $dev\$" >/dev/null; then ok "$dev is in the pool"; return 0; fi
  dev_guard "$dev" || return 0
  local have; have=$(blkid -p -o value -s TYPE -- "$dev" 2>/dev/null || true)
  [[ -n $have && $4 != 1 ]] && { conflict "$dev holds $have; the plan does not allow overwriting it"; return 0; }
  act "btrfs replace start $old $dev $tgt" && try btrfs replace start ${4:+-f} -- "$old" "$dev" "$tgt" &&
    { ok "started: btrfs replace status $tgt"; info "if $dev is larger, grow the filesystem once it finishes"; }
}
t_btrfs_remove() { local tgt=$1 dev=$2
  need btrfs btrfs-progs || return 0
  [[ $(mount_fs "$tgt") == btrfs ]] || { later "$tgt must be a mounted btrfs filesystem"; return 0; }
  case $dev in
    missing) btrfs filesystem show -- "$tgt" 2>/dev/null | grep -i missing >/dev/null || { ok "no device is missing"; return 0; } ;;
    /dev/*) btrfs filesystem show -- "$tgt" 2>/dev/null | grep -E " path $dev\$" >/dev/null || { ok "$dev is not in the pool"; return 0; } ;;
    *) btrfs filesystem show -- "$tgt" 2>/dev/null | grep -E "devid +$dev " >/dev/null || { ok "device $dev is not in the pool"; return 0; } ;;
  esac
  act "btrfs device remove $dev $tgt (moves its data first: this can take hours)" && try btrfs device remove -- "$dev" "$tgt" && ok "removed"
}
t_btrfs_resize() { local tgt=$1 id=${2:-1}
  need btrfs btrfs-progs || return 0
  [[ $(mount_fs "$tgt") == btrfs ]] || { later "$tgt must be a mounted btrfs filesystem"; return 0; }
  act "btrfs filesystem resize $id:max $tgt" && try btrfs filesystem resize "$id:max" "$tgt" >/dev/null && ok "grown"
}
t_subvolume_restore() { local snap=$1 p=$2 mark=$STATE/restore-${2//\//_}-${1//\//_} new=$2.restoring old
  need btrfs btrfs-progs || return 0
  if [[ -e $mark ]]; then ok "restored $(cat "$mark")"; return 0; fi
  btrfs subvolume show -- "$snap" >/dev/null 2>&1 || { later "$snap must be a btrfs subvolume"; return 0; }
  btrfs subvolume show -- "$p" >/dev/null 2>&1 || { later "$p must be a btrfs subvolume"; return 0; }
  if mounted "$p"; then conflict "$p is a mount point: mount the top level (subvolid=5) and restore it by its path there"; return 0; fi
  [[ -n $(btrfs subvolume list -o -- "$p" 2>/dev/null) ]] && { conflict "$p holds other subvolumes, which a restore would leave behind: move them first"; return 0; }
  [[ -e $new ]] && { conflict "$new is in the way: left over from an interrupted restore?"; return 0; }
  old=$p.before-restore-$STAMP
  act "restore $p from $snap (keeps the current one as $old)" || return 0
  try btrfs subvolume snapshot -- "$snap" "$new" >/dev/null || return 0
  try mv -T -- "$p" "$old" || return 0
  if ! try mv -T -- "$new" "$p"; then mv -T -- "$old" "$p" || conflict "$p is now at $old: move it back"; return 0; fi
  mkdir -p "$STATE"; date '+%F %T' >"$mark"; ok "restored; the previous one is at $old"
}
t_btrfs_quota() { local tgt=$1
  need btrfs btrfs-progs || return 0
  [[ $(mount_fs "$tgt") == btrfs ]] || { later "$tgt must be a mounted btrfs filesystem"; return 0; }
  if btrfs qgroup show -- "$tgt" >/dev/null 2>&1; then ok "quotas are on"; return 0; fi
  act "btrfs quota enable $tgt" && try btrfs quota enable -- "$tgt" && ok "on; it takes a while to count what is already there"
}
t_mount() { local src=$1 sv=$2 tgt=$3 fs=$4 opts=$5 pass=${6:-0} line have
  [[ -n $sv ]] && opts="subvol=$sv${opts:+,$opts}"
  line="$(esc "$src") $(esc "$tgt") $fs ${opts:-defaults} 0 $pass"
  have=$(fstab_line "$tgt")
  if [[ -n $have ]]; then
    if [[ $(awk '{print $1, $3}' <<<"$have") == "$(esc "$src") $fs" ]]; then ok "fstab: $have"
    else conflict "fstab has another line for $tgt: $have"; return 0; fi
  elif act "add to /etc/fstab: $line"; then
    fstab_backup; mkdir -p -- "$tgt"; printf '%s\n' "$line" >>/etc/fstab; fstab_verify || return 0; ok "fstab line added"
  else PLANNED_MOUNTS+=" $tgt:$fs"; return 0; fi     # a report: later tasks may make things on it
  if mounted "$tgt"; then ok "mounted"
  elif act "mount $tgt"; then try mount -- "$tgt" && ok "mounted"; fi
}
t_mount_options() { local tgt=$1 new=$2 have cur keep
  have=$(fstab_line "$tgt")
  [[ -n $have ]] || { later "/etc/fstab needs a line for $tgt"; return 0; }
  cur=$(awk '{print $4}' <<<"$have")
  keep=$(tr ',' '\n' <<<"$cur" | grep -E '^subvol(id)?=' | paste -sd, -) || true   # never lose the subvolume
  new=$(tr ',' '\n' <<<"$new" | grep -vE '^subvol(id)?=' | paste -sd, -)
  new=${keep:+$keep,}$new
  if [[ $cur == "$new" ]]; then ok "options $cur"; return 0; fi
  act "options of $tgt: $cur -> $new" || return 0
  fstab_backup
  SF_T="$(esc "$tgt")" awk -v o="$new" 'BEGIN {OFS="\t"} !/^[[:space:]]*#/ && $2 == ENVIRON["SF_T"] {$4 = o} {print}' /etc/fstab >"/etc/fstab.sf-new"
  cat "/etc/fstab.sf-new" >/etc/fstab; rm -f "/etc/fstab.sf-new"
  fstab_verify || return 0
  ok "fstab updated"
  if mounted "$tgt"; then mount -o remount -- "$tgt" 2>/dev/null && ok "remounted" ||
    info "remount refused (some options need a full unmount): they apply on the next mount"; fi
}
# An automount (x-systemd.automount, the owner's /mnt/net/data01-tr01, 2026-12-15) mounts the path again on its next use: the real mount
# goes first, then the automount is stopped, and once the fstab line is out systemd is reloaded so the units made from it go too
t_unmount() { local tgt=$1 have inner auto own reload=
  have=$(fstab_line "$tgt"); auto=$(automount_of "$tgt"); own=$(automount_own "$tgt")
  [[ -z $own ]] || info "$(basename -- "$own") is an enabled unit of its own ($own): it mounts $tgt again at boot. Disable it to keep it off"
  if ! mounted_real "$tgt" && [[ -z $have && -z $auto ]]; then ok "not mounted, no fstab line"; return 0; fi
  inner=$(mounts_inside "$tgt") || true
  [[ -z $inner ]] || { conflict "mounted inside $tgt: $inner"; return 0; }
  if mounted_real "$tgt" && act "umount $tgt"; then unmount_now "$tgt" || return 0; ok "unmounted"; fi
  if [[ -n $auto ]] && act "stop $auto (it mounts $tgt again on its next use)"; then
    # stopping it detaches whatever is on the path: something that used the path since the umount mounted it again, so leave it be
    if ((APPLY)) && mounted_real "$tgt"; then conflict "$tgt was mounted again through $auto since it was unmounted: something uses it. Stop that, then rerun"; return 0; fi
    try systemctl stop -- "$auto" || return 0; ok "automount stopped"
  fi
  command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]] && reload=1
  if [[ -n $have ]] && act "comment out the fstab line for $tgt${reload:+, and reload systemd so no unit is made from it}"; then
    fstab_backup
    SF_T="$(esc "$tgt")" awk -v tag="# storageforge-disabled $TODAY: " '!/^[[:space:]]*#/ && $2 == ENVIRON["SF_T"] {print tag $0; next} {print}' \
      /etc/fstab >"/etc/fstab.sf-new"; cat "/etc/fstab.sf-new" >/etc/fstab; rm -f "/etc/fstab.sf-new"
    fstab_verify comment || return 0
    ok "fstab line commented out"
    if [[ -n $reload ]]; then try systemctl daemon-reload && ok "systemd reloaded: no unit is made from that line any more"; fi
  fi
}
t_partition() { local disk=$1 fs=$2 label=$3 wipe=$4 table=${5:-gpt} flag=$6 more=$7 sw=${8:-} n part
  ((APPLY)) || plan_part "$disk"
  need parted parted || return 0
  part=$(part_of "$disk" 1); n=$(lsblk -nro TYPE -- "$disk" 2>/dev/null | grep -c part || true)
  if [[ -z $sw ]] && ((n == 1)) && [[ -b $part ]] && [[ -z $fs || $(blkid -p -o value -s TYPE -- "$part" 2>/dev/null) == "$fs" ]]; then
    ok "$disk has one partition${fs:+ with $fs}"; return 0; fi
  dev_guard "$disk" || return 0
  ((n == 0)) || [[ $wipe == 1 ]] || { conflict "$disk has $n partition(s); the plan doesn't allow replacing them"; return 0; }
  act "new $table table on $disk with one partition${flag:+ ($flag)}${sw:+ (wipe=$sw)}${fs:+, formatted $fs}" || return 0
  [[ -n $sw ]] && { wipe_dev "$disk" "$sw" 1 || return 0; }
  try wipefs -aq -- "$disk" && try parted -s -- "$disk" mklabel "$table" mkpart primary 1MiB 100% || return 0
  [[ -z $flag ]] || try parted -s -- "$disk" set 1 "$flag" on || return 0
  partprobe -- "$disk" 2>/dev/null || true; udevadm settle 2>/dev/null || true
  for _ in 1 2 3 4 5 6 7 8 9 10; do [[ -b $part ]] && break; sleep 0.5; done
  [[ -b $part ]] || { conflict "$part did not appear"; return 0; }
  ok "partitioned: $part"
  [[ -n $fs ]] && { mkfs_dev "$part" "$fs" "$label" "$more" && ok "formatted $part as $fs" || conflict "mkfs.$fs $part failed"; }
}
named_part() { lsblk -nrpo NAME,PARTLABEL -- "$1" 2>/dev/null | awk -v n="$2" '$2 == n { print $1; exit }'; }
plan_part() { # the next partition of disk, as the kernel will name it
  local n=$(lsblk -nro NAME "$1" | tail -n +2 | wc -l) sep=; [[ $1 == *[0-9] ]] && sep=p
  local p; for p in ${PLANNED_PARTS:-}; do [[ $p == "$1"* ]] && n=$((n + 1)); done
  PLANNED_PARTS+=" $1$sep$((n + 1))"
}
t_partition_add() { local disk=$1 name=$2 size=$3 fs=$4 label=$5 flag=$6 more=$7 part table start end num have
  need parted parted || return 0
  part=$(named_part "$disk" "$name")
  if [[ -z $part ]]; then
    dev_guard "$disk" || return 0
    table=$(parted -sm -- "$disk" print 2>/dev/null | awk -F: 'NR == 2 { print $6 }')
    if [[ -n $table && $table != unknown && $table != gpt ]]; then conflict "$disk has a $table table: added partitions need GPT"; return 0; fi
    if [[ $table == unknown || -z $table ]] && [[ -n $(blkid -p -o value -s TYPE -- "$disk" 2>/dev/null || true) ]]; then
      conflict "$disk holds a filesystem and no partition table: format or partition it instead"; return 0; fi
    start=$(parted -sm -- "$disk" unit MiB print 2>/dev/null | awk -F: '/^[0-9]+:/ { e = $3 + 0; if (e > m) m = e } END { printf "%d", (m == int(m) ? m : int(m) + 1) }')
    ((start >= 1)) || start=1
    if [[ -n $size ]]; then end=$((start + $(numfmt --from=iec "$size") / 1048576))MiB; else end=100%; fi
    ((APPLY)) || plan_part "$disk"
    act "add partition $name on $disk (${start}MiB to $end)${flag:+, flag $flag}" || { [[ -z $fs ]] || missing "would format it $fs"; return 0; }
    if [[ $table == unknown || -z $table ]]; then try parted -s -- "$disk" mklabel gpt || return 0; fi
    try parted -s -- "$disk" mkpart "$name" "${start}MiB" "$end" || return 0
    partprobe -- "$disk" 2>/dev/null || true; udevadm settle 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do part=$(named_part "$disk" "$name"); [[ -n $part ]] && break; sleep 0.5; done
    [[ -n $part ]] || { conflict "partition $name did not appear on $disk"; return 0; }
    if [[ -n $flag ]]; then
      num=$(parted -sm -- "$disk" print | awk -F: -v n="$name" '$6 == n { print $1; exit }')
      try parted -s -- "$disk" set "$num" "$flag" on || return 0
    fi
    ok "added $part"
  else ok "$part is named $name"; fi
  [[ -n $fs ]] || return 0
  have=$(blkid -p -o value -s TYPE -- "$part" 2>/dev/null || true)
  if [[ $have == "$fs" ]]; then ok "$part is $fs"
  elif [[ -n $have ]]; then conflict "$part holds $have, not $fs"
  elif act "mkfs.$fs $part"; then mkfs_dev "$part" "$fs" "$label" "$more" && ok "formatted $part as $fs" || conflict "mkfs.$fs $part failed"; fi
}
t_drive_tune() { local dev=$1 sched=$2 ra=$3 spin=$4 wc=$5 base=${1##*/} serial match rule hd=() file body now
  [[ -b $dev ]] || { later "$dev is not a block device here"; return 0; }
  serial=$(udevadm info -q property -n "$dev" 2>/dev/null | sed -n 's/^ID_SERIAL=//p' | head -n 1)
  if [[ -n $serial ]]; then match="ENV{ID_SERIAL}==\"$serial\""
  else match="KERNEL==\"$base\""; info "$dev reports no serial number: the rule follows the name $base"; fi
  rule="ACTION==\"add|change\", SUBSYSTEM==\"block\", ENV{DEVTYPE}==\"disk\", $match"
  [[ -n $sched ]] && rule+=", ATTR{queue/scheduler}=\"$sched\""
  [[ -n $ra ]] && rule+=", ATTR{queue/read_ahead_kb}=\"$ra\""
  case $spin in
    '') ;; off) hd+=(-S 0) ;;
    *) if ((spin <= 20)); then hd+=(-S "$((spin * 12))"); else hd+=(-S "$((240 + spin / 30))"); fi ;;
  esac
  case $wc in on) hd+=(-W 1) ;; off) hd+=(-W 0) ;; esac
  if ((${#hd[@]})); then
    need hdparm hdparm || return 0
    rule+=", RUN+=\"$(command -v hdparm) ${hd[*]} /dev/%k\""
  fi
  file=/etc/udev/rules.d/90-storageforge-$base.rules
  body="# Written by StorageForge: drive settings for $dev"$'\n'"$rule"
  now=$(cat "$file" 2>/dev/null || true)
  if [[ $now == "$body" ]]; then ok "$file"; return 0; fi
  act "write $file${now:+ (it differs)} and apply it" || return 0
  mkdir -p /etc/udev/rules.d; printf '%s\n' "$body" >"$file"
  udevadm control --reload 2>/dev/null || true
  try udevadm trigger --action=change --sysname-match="$base" || return 0
  udevadm settle 2>/dev/null || true
  ok "applied: $(sed -n 's/.*\[\(.*\)\].*/\1/p' "/sys/block/$base/queue/scheduler" 2>/dev/null || true) scheduler, read-ahead $(cat "/sys/block/$base/queue/read_ahead_kb" 2>/dev/null || echo '?') KiB"
}
t_format() { local dev=$1 fs=$2 label=$3 wipe=$4 more=$5 sw=${6:-} have
  have=$(blkid -p -o value -s TYPE -- "$dev" 2>/dev/null || true)
  if [[ -z $sw && $have == "$fs" && ( -z $label || $(blkid -p -o value -s LABEL -- "$dev" 2>/dev/null) == "$label" ) ]]; then ok "$dev is $fs"; return 0; fi
  dev_guard "$dev" || return 0
  [[ -z $have || $wipe == 1 ]] || { conflict "$dev holds $have; the plan doesn't allow destroying it"; return 0; }
  act "mkfs.$fs ${label:+-L $label }$dev${sw:+ (wipe=$sw)}${have:+ (destroys its $have)}" || return 0
  [[ -n $sw ]] && { wipe_dev "$dev" "$sw" 1 || return 0; }
  [[ -n $have ]] && { try wipefs -aq -- "$dev" || return 0; }
  mkfs_dev "$dev" "$fs" "$label" "$more" && ok "formatted" || conflict "mkfs.$fs $dev failed"
}
t_label() { local tgt=$1 label=$2 dev fs cur
  if [[ $tgt == /dev/* ]]; then dev=$tgt; fs=$(blkid -p -o value -s TYPE -- "$dev" 2>/dev/null || true)
  else mounted "$tgt" || { later "$tgt must be mounted"; return 0; }
    dev=$(findmnt -no SOURCE -- "$tgt" | sed 's/\[.*//'); fs=$(findmnt -no FSTYPE -- "$tgt"); fi
  cur=$(blkid -p -o value -s LABEL -- "$dev" 2>/dev/null || true)   # -p: probe, never the stale cache
  if [[ $cur == "$label" ]]; then ok "label $label"; return 0; fi
  act "label $dev ($fs) \"$label\" (was \"$cur\")" || return 0
  case $fs in
    ext2|ext3|ext4) try e2label "$dev" "$label" ;;
    btrfs) try btrfs filesystem label "$([[ $tgt == /dev/* ]] && echo "$dev" || echo "$tgt")" "$label" ;;
    xfs) try xfs_admin -L "$label" "$dev" ;;
    vfat) try fatlabel "$dev" "$label" ;;
    exfat) try exfatlabel "$dev" "$label" ;;
    *) conflict "labels on $fs are not handled"; return 0 ;;
  esac && ok "labelled"
}
send_reach() { # the other side of this send, as far as it can be seen from here. 1: this step stops, having said why
  local out
  case $(send_state) in
    not-enrolled) conflict "$S_ADDR $NOT_ENROLLED"; return 1 ;;
    no-key) later "$NO_KEY"; return 1 ;;
  esac
  out=$(there recv-probe 2>&1) && return 0
  later "cannot run $S_TOOL on $(there_name): $(send_why "$out")"; return 1
}
t_btrfs_send() { local s=$1 par=$2 dir=$3 name=${1##*/} st want ro
  need btrfs btrfs-progs || return 0
  send_to btrfs "$4" "$5" "$6" "$dir"
  send_reach || return 0
  if ! st=$(there recv-state "$name"); then conflict "could not look at $dir/$name on $(there_name)"; return 0; fi
  want=$(send_id_btrfs "$s")
  case $st in
    done\ *) if [[ -n $want && $st != "done $want" ]]; then conflict "$dir/$name on $(there_name) is another snapshot with this name"; else ok "$dir/$name is already there"; fi; return 0 ;;
    partial) conflict "$dir/$name is there but is not a finished copy (an interrupted send?): delete it with btrfs subvolume delete, then rerun"; return 0 ;;
    other) conflict "$dir/$name is there, and it is not a subvolume"; return 0 ;;
  esac
  btrfs subvolume show -- "$s" >/dev/null 2>&1 || { later "$s must be a btrfs subvolume"; return 0; }
  ro=$(btrfs property get -ts -- "$s" ro 2>/dev/null || true)
  [[ $ro == ro=true ]] || { conflict "$s is not read-only: btrfs only sends read-only snapshots"; return 0; }
  if [[ -n $par ]]; then
    btrfs subvolume show -- "$par" >/dev/null 2>&1 || { later "$par must exist here"; return 0; }
    st=$(there recv-state "${par##*/}" 2>/dev/null) && [[ $st == done\ * ]] ||
      { conflict "$dir/${par##*/} is not on the other side: send $par there first"; return 0; }
  fi
  act "btrfs send ${par:+-p $par }$s | btrfs receive $dir on $(there_name)" || return 0
  there recv-mkdir || { conflict "cannot make $dir"; return 0; }
  if send_stream "$name" "$want" btrfs send ${par:+-p "$par"} -- "$s"; then ok "sent, and the copy there says it is this snapshot"
  else conflict "the send failed, and nothing it left stays on $(there_name): see above. Rerun when the cause is gone"; fi
}
zfs_exists() { zfs list -H -o name -t "${2:-all}" -- "$1" >/dev/null 2>&1; }
t_zfs_pool() { local pool=$1 level=$2 devs=$3 mp=$4 wipe=$5 ashift=${6:-12} vdev=() d arr props=() x more=()
  need zpool zfsutils-linux || return 0
  if zpool list -H -o name -- "$pool" >/dev/null 2>&1; then ok "pool $pool exists"; return 0; fi
  read -ra arr <<<"$devs"
  devs_guard "$wipe" "${arr[@]}" || return 0
  [[ $level == stripe ]] || vdev=("$level")
  act "zpool create $pool $level $devs${mp:+ (mounted at $mp)}" || return 0
  if [[ $wipe == 1 ]]; then for d in "${arr[@]}"; do try wipefs -aq -- "$d" || return 0; done; fi
  IFS=, read -ra more <<<"$7"; for x in ${more[@]+"${more[@]}"}; do props+=(-o "$x"); done
  IFS=, read -ra more <<<"$8"; for x in ${more[@]+"${more[@]}"}; do props+=(-O "$x"); done
  try zpool create -o "ashift=$ashift" ${props[@]+"${props[@]}"} ${wipe:+-f} ${mp:+-m "$mp"} -- "$pool" ${vdev[@]+"${vdev[@]}"} "${arr[@]}" && ok "created"
}
t_zfs_dataset() { local ds=$1 mp=$2 opts=$3 o k v have
  need zfs zfsutils-linux || return 0
  # zfs set before OpenZFS 2.2 parses no options, so it takes "--" for a dataset: the name can't be an option
  [[ $ds == -* ]] && { conflict "$ds is not a dataset name"; return 1; }
  if ! zfs_exists "$ds" filesystem; then
    zfs_exists "${ds%%/*}" filesystem || { later "pool ${ds%%/*} must exist"; return 0; }
    act "zfs create -p $ds" && try zfs create -p -- "$ds" && ok "created" || return 0
  else ok "dataset $ds exists"; fi
  local props=() more=()
  [[ -n $mp ]] && props+=("mountpoint=$mp")
  IFS=, read -ra more <<<"$opts"
  for o in ${props[@]+"${props[@]}"} ${more[@]+"${more[@]}"}; do
    k=${o%%=*}; v=${o#*=}
    have=$(zfs get -H -o value "$k" -- "$ds" 2>/dev/null || true)
    if [[ $have == "$v" ]]; then ok "$k=$v"
    elif act "zfs set $k=$v $ds (now ${have:-unset})"; then try zfs set "$k=$v" "$ds" && ok "$k=$v"; fi
  done
}
t_zfs_snapshot() { local ds=$1 name=$2
  need zfs zfsutils-linux || return 0
  if zfs_exists "$ds@$name" snapshot; then ok "snapshot $ds@$name exists"; return 0; fi
  zfs_exists "$ds" filesystem || { later "dataset $ds must exist"; return 0; }
  act "zfs snapshot ${3:+-r }$ds@$name" && try zfs snapshot ${3:+-r} -- "$ds@$name" && ok "snapshot taken"
}
t_zfs_send() { local ds=$1 name=$2 base=$3 dest=$4 rec=$5 raw=$6 flags=() st want
  need zfs zfsutils-linux || return 0
  send_to zfs "$7" "$8" "$9" "$dest"
  send_reach || return 0
  if ! st=$(there recv-state "$name"); then conflict "could not look at $dest@$name on $(there_name)"; return 0; fi
  want=$(send_id_zfs "$ds@$name")
  if [[ $st == done\ * ]]; then
    if [[ -n $want && $st != "done $want" ]]; then conflict "$dest@$name on $(there_name) is another snapshot with this name"; else ok "$dest@$name is already there"; fi
    return 0
  fi
  zfs_exists "$ds@$name" snapshot || { later "snapshot $ds@$name must exist"; return 0; }
  if [[ -n $base ]]; then
    zfs_exists "$ds@$base" snapshot || { later "snapshot $ds@$base must exist here"; return 0; }
    st=$(there recv-state "$base" 2>/dev/null) && [[ $st == done\ * ]] ||
      { conflict "$dest@$base is not on the other side: send it there first"; return 0; }
  elif [[ $(there recv-root 2>/dev/null) == present ]]; then
    conflict "$dest already exists there and I never overwrite it: give an earlier snapshot both sides have"; return 0
  fi
  [[ -n $rec ]] && flags+=(-R)
  [[ -n $raw ]] && flags+=(-w)
  [[ -n $base ]] && flags+=(-i "@$base")
  act "zfs send ${flags[*]-} $ds@$name | zfs receive -u $dest on $(there_name)" || return 0
  if send_stream "$name" "$want" zfs send ${flags[@]+"${flags[@]}"} -- "$ds@$name"; then ok "sent, and the copy there says it is this snapshot"
  else conflict "the send failed: see above"; fi
}
t_zfs_scrub() { local pool=$1
  need zpool zfsutils-linux || return 0
  zpool list -H -o name -- "$pool" >/dev/null 2>&1 || { later "pool $pool must exist"; return 0; }
  if zpool status -- "$pool" | grep 'scrub in progress' >/dev/null; then ok "a scrub is running"; return 0; fi
  if [[ -e $STATE/zfs-scrub-$pool ]]; then ok "started $(cat "$STATE/zfs-scrub-$pool"): zpool status $pool"; return 0; fi
  act "zpool scrub $pool" && try zpool scrub -- "$pool" &&
    { mkdir -p "$STATE"; date '+%F %T' >"$STATE/zfs-scrub-$pool"; ok "started: zpool status $pool"; }
}
t_zpool_online() { local pool=$1 dev=$2 state=$3
  need zpool zfsutils-linux || return 0
  zpool list -H -o name -- "$pool" >/dev/null 2>&1 || { later "pool $pool must exist"; return 0; }
  if [[ $state == offline ]]; then
    act "zpool offline $pool $dev" && try zpool offline -- "$pool" "$dev" && ok "offlined $dev in $pool"
  else
    act "zpool online $pool $dev" && try zpool online -- "$pool" "$dev" && ok "onlined $dev in $pool"
  fi
}
vg_exists() { vgs --noheadings -o vg_name -- "$1" >/dev/null 2>&1; }
lv_exists() { lvs --noheadings -o lv_name -- "$1/$2" >/dev/null 2>&1; }
t_lvm_vg() { local vg=$1 devs=$2 wipe=$3 d arr
  need vgcreate lvm2 || return 0
  if vg_exists "$vg"; then ok "volume group $vg exists"; return 0; fi
  read -ra arr <<<"$devs"
  devs_guard "$wipe" "${arr[@]}" || return 0
  act "vgcreate $vg $devs" || return 0
  if [[ $wipe == 1 ]]; then for d in "${arr[@]}"; do try wipefs -aq -- "$d" || return 0; done; fi
  try vgcreate -y -- "$vg" "${arr[@]}" >/dev/null && ok "created"
}
t_lvm_vg_extend() { local vg=$1 dev=$2 wipe=$3
  need vgextend lvm2 || return 0
  vg_exists "$vg" || { later "volume group $vg must exist"; return 0; }
  if [[ $(pvs --noheadings -o vg_name -- "$dev" 2>/dev/null | tr -d ' ') == "$vg" ]]; then ok "$dev is in $vg"; return 0; fi
  devs_guard "$wipe" "$dev" || return 0
  act "vgextend $vg $dev" || return 0
  [[ $wipe == 1 ]] && { try wipefs -aq -- "$dev" || return 0; }
  try vgextend -y -- "$vg" "$dev" >/dev/null && ok "added"
}
t_lvm_lv() { local vg=$1 lv=$2 size=$3 fs=$4 label=$5 dev=/dev/$1/$2 have
  need lvcreate lvm2 || return 0
  if lv_exists "$vg" "$lv"; then ok "volume $vg/$lv exists"
  else
    vg_exists "$vg" || { later "volume group $vg must exist"; return 0; }
    # -Wn: a new volume can land on old filesystem signatures; it is only formatted below if the plan asks
    act "lvcreate -L $size -n $lv $vg" && try lvcreate -y -Wn -L "$size" -n "$lv" -- "$vg" >/dev/null && ok "created" || return 0
    udevadm settle 2>/dev/null || true
  fi
  [[ -n $fs ]] || return 0
  have=$(blkid -p -o value -s TYPE -- "$dev" 2>/dev/null || true)
  if [[ $have == "$fs" ]]; then ok "$dev is $fs"
  elif [[ -n $have ]]; then conflict "$dev holds $have"
  elif act "mkfs.$fs $dev"; then mkfs_dev "$dev" "$fs" "$label" && ok "formatted" || conflict "mkfs.$fs $dev failed"; fi
}
t_lvm_extend() { local vg=$1 lv=$2 size=$3 now want
  need lvextend lvm2 || return 0
  lv_exists "$vg" "$lv" || { later "volume $vg/$lv must exist"; return 0; }
  now=$(lvs --noheadings --nosuffix --units b -o lv_size -- "$vg/$lv" | tr -d ' ')
  want=$(numfmt --from=iec "$size")
  if ((now >= want)); then ok "$vg/$lv is already $(human "$now")"; return 0; fi
  # LVM refuses to resize an active volume with a classic snapshot, and says only to deactivate it
  if [[ $(lvs --noheadings -o lv_attr -- "$vg/$lv" | tr -d ' ') == o* ]]; then conflict "$vg/$lv has a snapshot and LVM cannot grow it while it does: remove the snapshot first (lvs -o lv_name,origin $vg)"; return 0; fi
  # -y: on an unmounted filesystem it asks before mounting it to grow it, and nobody is here to answer
  act "lvextend -r -L $size $vg/$lv (now $(human "$now"))" && try lvextend -y -r -L "$size" -- "$vg/$lv" >/dev/null && ok "grown"
}
t_lvm_snapshot() { local vg=$1 lv=$2 name=$3 size=$4
  need lvcreate lvm2 || return 0
  if lv_exists "$vg" "$name"; then ok "snapshot $vg/$name exists"; return 0; fi
  lv_exists "$vg" "$lv" || { later "volume $vg/$lv must exist"; return 0; }
  act "lvcreate -s ${size:+-L $size }-n $name $vg/$lv" && try lvcreate -y -s ${size:+-L "$size"} -n "$name" -- "$vg/$lv" >/dev/null && ok "snapshot taken"
}

same() { # n host title first: a task the same as the one before it on its host, done there
  [[ -n $ONLY && $ONLY != "$1" ]] && return 0
  section "$1. $3"
  if [[ $2 != "$ME" ]]; then skip "runs on $2"; return 0; fi
  if [[ $ONLY == "$1" ]]; then conflict "the same as task $4, which does it: run --task $4"; return 0; fi
  info "the same as task $4, which does it: skipped"
}
run() { # n host type title args...
  local n=$1 host=$2 type=$3 desc=$4; shift 4
  [[ -n $ONLY && $ONLY != "$n" ]] && return 0
  section "$n. $desc"
  if [[ $host != "$ME" ]]; then skip "runs on $host: ./$(basename "$0") --host <user>@$host ${ARGS[*]}"; return 0; fi
  if ((STOPPED)); then info "skipped: an earlier task failed"; return 0; fi
  CUR_DESTRUCTIVE=0; case $type in partition|partition-add|format|btrfs-add|btrfs-replace|btrfs-remove|zfs-pool|lvm-vg|lvm-vg-extend) CUR_DESTRUCTIVE=1 ;; @DESTRUCTIVE@) CUR_DESTRUCTIVE=1 ;; esac
  local before=$PROBLEMS
  "t_${type//-/_}" "$@" '' '' '' '' '' '' '' '' || true      # padded: every task function can read its optional arguments
  if ((APPLY && PROBLEMS > before)); then STOPPED=1; fi
}

echo "${H}$PLAN${N0} · $MODE on $(uname -n)$( ((DESTRUCTIVE)) && echo ' · destructive tasks allowed')"
((APPLY)) || [[ $EUID -eq 0 ]] || info "(reporting as $(id -un): folders it can't read look missing; sudo shows everything)"
"""

CHANGE_TAIL = r"""
echo
if ((PROBLEMS)); then echo "${R}$PROBLEMS problem(s)${N0}$( ((STOPPED)) && echo ', stopped at the first one')"; exit 1; fi
finished
"""


# ── the Ansible playbook ────────────────────────────────────────────────
ANSIBLE_GATE = 'storageforge_destructive | default(false) | bool'


def _gated(made: dict | list) -> dict | list:
    """Every task of a destructive step runs only with -e storageforge_destructive=true, whichever module wrote it: a
    task's own when: stays and the gate is added to it."""
    for task in made if isinstance(made, list) else [made]:
        if 'destructive' not in (task.get('tags') or []):
            task['tags'] = [*(task.get('tags') or []), 'destructive']
        when = task.get('when')
        whens = when if isinstance(when, list) else [when] if when else []
        if ANSIBLE_GATE not in whens:
            task['when'] = [ANSIBLE_GATE, *whens] if whens else ANSIBLE_GATE
    return made


def _ansible_task(t: dict, c: Host | None, conn: Conn | None = None) -> dict:
    p, k = t['params'], t['type']
    if k in EXTRA:
        made = EXTRA[k]['ansible'](t, conn) if EXTRA[k].get('args_of') else EXTRA[k]['ansible'](t)
        return _gated(made) if TYPES[k].get('destructive') else made
    name = title(t)
    q = shlex.quote
    if k == 'dir':
        return {'name': name, 'ansible.builtin.file': {k2: v for k2, v in (('path', p['path']), ('state', 'directory'),
                ('owner', p['owner']), ('group', p['group']), ('mode', p['mode'])) if v}}
    if k == 'perms':
        if not (p['recursive'] and p['mode']):
            return {'name': name, 'ansible.builtin.file': {k2: v for k2, v in (('path', p['path']), ('owner', p['owner']),
                    ('group', p['group']), ('mode', p['mode']), ('recurse', p['recursive'] or None)) if v}}
        # recursive covers owner and group only (as in the script): the file module's recurse would give every file
        # inside the folder's mode too
        tasks = [{'name': f'{name}: mode', 'ansible.builtin.file': {'path': p['path'], 'mode': p['mode']}}]
        if p['owner'] or p['group']:
            tasks.insert(0, {'name': f'{name}: owner and group inside too', 'ansible.builtin.file': {k2: v for k2, v in (
                ('path', p['path']), ('owner', p['owner']), ('group', p['group']), ('recurse', True)) if v}})
        return tasks
    if k == 'symlink':
        return {'name': name, 'ansible.builtin.file': {'src': p['target'], 'dest': p['path'], 'state': 'link'}}
    if k == 'rename':
        return {'name': name, 'ansible.builtin.command': {'argv': ['mv', '-T', '--', p['path'], p['dest']],
                'creates': p['dest'], 'removes': p['path']}}
    if k == 'trash':
        return {'name': name, 'ansible.builtin.shell': {'cmd': (
            f'set -e; p={q(p["path"])}; a=$(cd "$(dirname "$p")" && pwd -P)/$(basename "$p")\n'
            # the host's one trash: the local drive with the most free space, as the plan's script picks it
            'h=${SF_TRASH_HOME:-$(df -P -B1 -l -x tmpfs -x devtmpfs -x squashfs -x overlay -x vfat -x efivarfs -x iso9660 -x ramfs | '
            "awk 'NR > 1 && $6 !~ /^\\/(boot|efi|snap|run|dev|proc|sys)(\\/|$)/ && $6 !~ /^\\/var\\/lib\\/(docker|containers)(\\/|$)/ { print $4 \"\\t\" $6 }' | "
            'sort -rn | head -n 1 | cut -f2)}\n'
            'dest="${h%/}/.storageforge-trash/$(date +%F)/${a#/}"; mkdir -p "$(dirname "$dest")"; chmod 700 "${h%/}/.storageforge-trash"\n'
            'mv -T -- "$p" "$dest"\n'), 'removes': p['path']}}
    if k == 'subvolume':
        task = {'name': name, 'ansible.builtin.command': {'argv': ['btrfs', 'subvolume', 'create', p['path']], 'creates': p['path']}}
        return [task, {'name': f'No copy-on-write on {p["path"]}', 'ansible.builtin.command': {'argv': ['chattr', '+C', p['path']]},
                       'changed_when': False}] if p['nocow'] else task
    if k == 'snapshot':
        return {'name': name, 'ansible.builtin.command': {'argv': ['btrfs', 'subvolume', 'snapshot'] + (['-r'] if p['readonly'] else [])
                + [p['source'], p['dest']], 'creates': p['dest']}}
    if k == 'to-subvolume':
        return {'name': name, 'ansible.builtin.shell': {'executable': '/bin/bash', 'cmd': (
            f'set -euo pipefail; p={q(p["path"])}\n'
            'if btrfs subvolume show "$p" >/dev/null 2>&1; then echo unchanged; exit 0; fi\n'
            's=$(date +%Y%m%d-%H%M%S); new="$p.sf-subvol-$s"; old="$p.sf-folder-$s"\n'
            'btrfs subvolume create "$new" >/dev/null; chown --reference="$p" "$new"; chmod --reference="$p" "$new"\n'
            'cp -a --reflink=always "$p/." "$new/"\n'
            '[ "$(find "$p" | wc -l)" = "$(find "$new" | wc -l)" ] || { echo "copy incomplete: $new kept, $p untouched" >&2; exit 1; }\n'
            'mv -T "$p" "$old"; mv -T "$new" "$p"; echo "original folder kept at $old (move it to the trash when sure)"\n')},
            'register': 'sf_out', 'changed_when': "'unchanged' not in sf_out.stdout"}
    if k == 'mount':
        opts = ','.join(x for x in ([f'subvol={p["subvol"]}'] if p['subvol'] else []) + ([p['options']] if p['options'] else [])) or 'defaults'
        return {'name': name, 'ansible.posix.mount': {'src': p['source'], 'path': p['target'], 'fstype': p['fstype'],
                'opts': opts, 'state': 'mounted', 'backup': True}}
    if k == 'mount-options':
        m = (c.mounted.get(p['target']) if c else None) or {}
        src = (m.get('source') or '').split('[')[0]
        sv = re.search(r'\[/?([^\]]+)\]', m.get('source') or '')
        opts = ','.join(([f'subvol={sv.group(1)}'] if sv else []) + [o for o in p['options'].split(',') if not o.startswith('subvol')])
        return [{'name': name, 'ansible.posix.mount': {'src': src or 'CHECK-ME', 'path': p['target'], 'fstype': m.get('fstype') or 'auto',
                 'opts': opts, 'state': 'present', 'backup': True}, 'register': 'sf_mnt'},
                {'name': f'Remount {p["target"]}', 'ansible.builtin.command': {'argv': ['mount', '-o', 'remount', p['target']]},
                 'when': 'sf_mnt is changed'}]
    if k == 'unmount':
        return {'name': name, 'ansible.posix.mount': {'path': p['target'], 'state': 'absent', 'backup': True}}
    gate = {'tags': ['destructive'], 'when': 'storageforge_destructive | default(false) | bool'}
    if k == 'partition':
        tasks = []
        if p.get('secure_wipe'):
            tasks.append({'name': f'Securely wipe {p["disk"]} ({p["secure_wipe"]})', 'ansible.builtin.shell': {'executable': '/bin/bash', 'cmd': steps_storage.ansible_wipe(p['disk'], p['secure_wipe'])}, **gate})
        tasks.append({'name': name, 'community.general.parted': {'device': p['disk'], 'label': p['table'] or 'gpt', 'number': 1, 'state': 'present',
                      'part_start': '1MiB', 'part_end': '100%', **({'flags': [p['flag']]} if p['flag'] else {})}, **gate})
        if p['fstype']:
            part = p['disk'] + ('p1' if p['disk'][-1].isdigit() else '1')
            tasks.append({'name': f'Format {part} as {p["fstype"]}', 'community.general.filesystem': {k2: v for k2, v in (
                ('dev', part), ('fstype', p['fstype']), ('opts', _mkfs_opts(p))) if v}, **gate})
        return tasks
    if k == 'format':
        fmt_task = {'name': name, 'community.general.filesystem': {k2: v for k2, v in (
            ('dev', p['device']), ('fstype', p['fstype']), ('force', p['wipe'] or p.get('secure_wipe') or None), ('opts', _mkfs_opts(p))) if v}, **gate}
        if p.get('secure_wipe'):
            return [{'name': f'Securely wipe {p["device"]} ({p["secure_wipe"]})', 'ansible.builtin.shell': {'executable': '/bin/bash', 'cmd': steps_storage.ansible_wipe(p['device'], p['secure_wipe'])}, **gate}, fmt_task]
        return fmt_task
    if k == 'btrfs-add':
        return {'name': name, 'ansible.builtin.command': {'argv': ['btrfs', 'device', 'add'] + (['-f'] if p['wipe'] else [])
                + [p['device'], p['target']]}, **gate}
    if k == 'btrfs-balance':
        need = max(MIN_DEVICES[p['data']], MIN_DEVICES[p['metadata']])
        t = shlex.quote(p['target'])
        return {'name': name, 'ansible.builtin.shell': {'executable': '/bin/bash', 'cmd': (
            f'room=$(btrfs device usage -b -- {t} | awk {shlex.quote(BTRFS_ROOM_AWK)})\n'
            f'if ((room >= 0 && room < {need})); then echo "not converted: only $room device(s) have unallocated room, and this needs {need}. '
            f'Reclaim free space first" >&2; exit 1; fi\n'
            f'btrfs balance start --bg -dconvert={p["data"]} -mconvert={p["metadata"]} -- {t}')}}
    if k == 'scrub':
        return {'name': name, 'ansible.builtin.command': {'argv': ['btrfs', 'scrub', 'start', p['target']]}}
    if k == 'btrfs-reclaim':
        return {'name': name, 'ansible.builtin.command': {'argv': ['btrfs', 'balance', 'start', '--bg', f'-dusage={p["dusage"] or 50}',
                f'-musage={p["musage"] or 30}', p['target']]}}
    if k == 'btrfs-replace':
        return {'name': name, 'ansible.builtin.command': {'argv': ['btrfs', 'replace', 'start'] + (['-f'] if p['wipe'] else [])
                + ['--', p['old'], p['device'], p['target']]}, **gate}
    if k == 'btrfs-remove':
        return {'name': name, 'ansible.builtin.command': {'argv': ['btrfs', 'device', 'remove', '--', p['device'], p['target']]}, **gate}
    if k == 'btrfs-resize':
        return {'name': name, 'ansible.builtin.command': {'argv': ['btrfs', 'filesystem', 'resize', f'{p["devid"] or 1}:max', p['target']]}}
    if k == 'btrfs-quota':
        return {'name': name, 'ansible.builtin.command': {'argv': ['btrfs', 'quota', 'enable', p['target']]}}
    if k == 'subvolume-restore':
        return {'name': name, 'ansible.builtin.shell': {'cmd': (
            f'set -e; s={q(p["source"])}; p={q(p["path"])}; old="$p.before-restore-$(date +%Y%m%d-%H%M%S)"\n'
            'if mountpoint -q -- "$p"; then echo "$p is a mount point" >&2; exit 1; fi\n'
            'if [ -n "$(btrfs subvolume list -o -- "$p")" ]; then echo "$p holds other subvolumes" >&2; exit 1; fi\n'
            'btrfs subvolume snapshot -- "$s" "$p.restoring"\nmv -T -- "$p" "$old"\nmv -T -- "$p.restoring" "$p"\n')}}
    if k == 'label':
        return {'name': name, 'ansible.builtin.shell': {'cmd': (
            f't={q(p["target"])}; l={q(p["label"])}\n'
            'case $t in /dev/*) d=$t; fs=$(blkid -p -o value -s TYPE "$d") ;; *) d=$(findmnt -no SOURCE "$t" | sed "s/\\[.*//"); fs=$(findmnt -no FSTYPE "$t") ;; esac\n'
            '[ "$(blkid -p -o value -s LABEL "$d")" = "$l" ] && { echo unchanged; exit 0; }\n'
            'case $fs in ext*) e2label "$d" "$l" ;; btrfs) btrfs filesystem label "$t" "$l" ;; xfs) xfs_admin -L "$l" "$d" ;;\n'
            '  vfat) fatlabel "$d" "$l" ;; exfat) exfatlabel "$d" "$l" ;; *) echo "labels on $fs are not handled" >&2; exit 1 ;; esac\n')},
            'register': 'sf_out', 'changed_when': "'unchanged' not in sf_out.stdout"}
    return _ansible_storage(t, gate, c)


def _mkfs_opts(p: dict) -> str | None:
    label = (f'-n {shlex.quote(p["label"])}' if p['fstype'] == 'vfat' else f'-L {shlex.quote(p["label"])}') if p['label'] else ''
    return ' '.join(x for x in (label, mkfs_args(p['fstype'], p.get('mkfs') or '')) if x) or None


def _ansible_storage(t: dict, gate: dict, c: Host | None = None) -> dict:
    """ZFS, LVM and send tasks, which have no module every install has: a shell step that looks first, like the script."""
    p, k = t['params'], t['type']
    q = shlex.quote

    def guarded(test: str, cmd: str, **extra) -> dict:
        return {'name': title(t), 'ansible.builtin.shell': {'executable': '/bin/bash', 'cmd': (
            f'set -euo pipefail\nif {test}; then echo unchanged; exit 0; fi\n{cmd}\n')},
            'register': 'sf_out', 'changed_when': "'unchanged' not in sf_out.stdout", **extra}

    if k in ('btrfs-send', 'zfs-send') and p['dest_host'] and not (c and receiving.is_local(hosts(c.conn), c.h, p['dest_host'])):
        return {'name': title(t), 'ansible.builtin.fail': {'msg': (
            f'A send to {p["dest_host"]} is a signed run on both hosts, with a key of its own and no root login between them. A playbook has neither: deploy this plan from StorageForge.')}}
    if k == 'btrfs-send':
        name = p['source'].rstrip('/').rsplit('/', 1)[-1]
        flag = f'-p {q(p["parent"])} ' if p['parent'] else ''
        return guarded(f'btrfs subvolume show -- {q(p["dest"] + "/" + name)} >/dev/null 2>&1',
                       f'btrfs send {flag}-- {q(p["source"])} | btrfs receive -- {q(p["dest"])}')
    if k == 'zfs-send':
        flags = ('-R ' if p['recursive'] else '') + ('-w ' if p['raw'] else '') + (f'-i {q("@" + p["base"])} ' if p['base'] else '')
        return guarded(f'zfs list -H -t snapshot -- {q(p["dest"] + "@" + p["name"])} >/dev/null 2>&1',
                       f'zfs send {flags}-- {q(p["dataset"] + "@" + p["name"])} | zfs receive -u -- {q(p["dest"])}')
    if k == 'zfs-pool':
        vdev = '' if p['level'] == 'stripe' else p['level'] + ' '
        force = '-f ' if p['wipe'] else ''
        mp = f'-m {q(p["mountpoint"])} ' if p['mountpoint'] else ''
        props = ''.join(f'{flag} {q(o)} ' for flag, key in (('-o', 'pool_props'), ('-O', 'fs_props')) for o in p[key].split(',') if o)
        return guarded(f'zpool list -H -- {q(p["pool"])} >/dev/null 2>&1',
                       f'zpool create -o ashift={p["ashift"] or 12} {props}{force}{mp}-- {q(p["pool"])} {vdev}' + ' '.join(q(d) for d in p['devices'].split()), **gate)
    if k == 'zfs-dataset':
        props = ([f'mountpoint={p["mountpoint"]}'] if p['mountpoint'] else []) + [o for o in p['options'].split(',') if o]
        opts = ''.join(f'-o {q(o)} ' for o in props)
        return guarded(f'zfs list -H -- {q(p["dataset"])} >/dev/null 2>&1', f'zfs create -p {opts}-- {q(p["dataset"])}')
    if k == 'zfs-snapshot':
        snap = q(f'{p["dataset"]}@{p["name"]}')
        return guarded(f'zfs list -H -t snapshot -- {snap} >/dev/null 2>&1', f'zfs snapshot {"-r " if p["recursive"] else ""}-- {snap}')
    if k == 'zfs-scrub':
        return guarded(f'zpool status -- {q(p["pool"])} | grep "scrub in progress" >/dev/null', f'zpool scrub -- {q(p["pool"])}')
    if k == 'zpool-online':
        verb = 'offline' if p['state'] == 'offline' else 'online'
        return shell_task(t, f'zpool {verb} -- {q(p["pool"])} {q(p["device"])}')
    if k == 'lvm-vg':
        return guarded(f'vgs -- {q(p["vg"])} >/dev/null 2>&1', f'vgcreate -y -- {q(p["vg"])} ' + ' '.join(q(d) for d in p['devices'].split()), **gate)
    if k == 'lvm-vg-extend':
        return guarded(f'[ "$(pvs --noheadings -o vg_name -- {q(p["device"])} 2>/dev/null | tr -d " ")" = {q(p["vg"])} ]',
                       f'vgextend -y -- {q(p["vg"])} {q(p["device"])}', **gate)
    # partition-add and drive-tune carry no vg or lv, so the name is only built for the LVM steps.
    lv = q(f'{p["vg"]}/{p["lv"]}') if 'vg' in p and 'lv' in p else None
    if k == 'lvm-lv':
        fmt = f'\nmkfs.{p["fstype"]} {q("/dev/" + p["vg"] + "/" + p["lv"])}' if p['fstype'] else ''
        return guarded(f'lvs -- {lv} >/dev/null 2>&1', f'lvcreate -y -Wn -L {q(p["size"])} -n {q(p["lv"])} -- {q(p["vg"])}{fmt}')
    if k == 'lvm-extend':
        return guarded(f'[ "$(lvs --noheadings --nosuffix --units b -o lv_size -- {lv} | tr -d " ")" -ge "$(numfmt --from=iec {q(p["size"])})" ]',
                       f'lvextend -y -r -L {q(p["size"])} -- {lv}')
    if k == 'lvm-snapshot':
        size = f'-L {q(p["size"])} ' if p['size'] else ''
        return guarded(f'lvs -- {q(p["vg"] + "/" + p["name"])} >/dev/null 2>&1', f'lvcreate -y -s {size}-n {q(p["name"])} -- {lv}')
    if k == 'partition-add':
        disk, nm = q(p['disk']), q(p['name'])
        size = f'$((start + $(numfmt --from=iec {q(p["size"])}) / 1048576))MiB' if p['size'] else '100%'
        flag = (f'parted -s -- {disk} set "$(parted -sm -- {disk} print | awk -F: -v n={nm} \'$6 == n {{ print $1; exit }}\')" {q(p["flag"])} on\n'
                if p['flag'] else '')
        fmt = (f'udevadm settle\npart=$(lsblk -nrpo NAME,PARTLABEL -- {disk} | awk -v n={nm} \'$2 == n {{ print $1; exit }}\')\n'
               f'mkfs.{p["fstype"]} {_mkfs_opts(p) or ""} "$part"\n' if p['fstype'] else '')
        return {**guarded(f'grep -qxF -- {nm} < <(lsblk -nrpo PARTLABEL -- {disk})',
                          f'parted -sm -- {disk} print >/dev/null 2>&1 || parted -s -- {disk} mklabel gpt\n'
                          f'start=$(parted -sm -- {disk} unit MiB print | awk -F: \'/^[0-9]+:/ {{ e = $3 + 0; if (e > m) m = e }} END {{ printf "%d", (m == int(m) ? m : int(m) + 1) }}\')\n'
                          f'[ "$start" -ge 1 ] || start=1\nparted -s -- {disk} mkpart {nm} "${{start}}MiB" "{size}"\n{flag}{fmt}'), **gate}
    if k == 'drive-tune':
        base = p['device'].rsplit('/', 1)[-1]
        spin = {'off': 0, '10': 120, '20': 240, '30': 241, '60': 242, '120': 244}.get(p['spindown'])
        hd = ' '.join(x for x in (f'-S {spin}' if spin is not None else '', {'on': '-W 1', 'off': '-W 0'}.get(p['write_cache'], '')) if x)
        rule = ''.join(x for x in (f', ATTR{{queue/scheduler}}=\\"{p["scheduler"]}\\"' if p['scheduler'] else '',
                                   f', ATTR{{queue/read_ahead_kb}}=\\"{p["read_ahead"]}\\"' if p['read_ahead'] else ''))
        run = f', RUN+=\\"$(command -v hdparm) {hd} /dev/%k\\"' if hd else ''
        return {'name': title(t), 'ansible.builtin.shell': {'executable': '/bin/bash', 'cmd': (
            f'set -euo pipefail\nserial=$(udevadm info -q property -n {q(p["device"])} | sed -n "s/^ID_SERIAL=//p" | head -n 1)\n'
            # an if, not ${serial:+...}: the } of ENV{ID_SERIAL} would end that expansion early
            f'if [ -n "$serial" ]; then match="ENV{{ID_SERIAL}}==\\"$serial\\""; else match="KERNEL==\\"{base}\\""; fi\n'
            f'body="ACTION==\\"add|change\\", SUBSYSTEM==\\"block\\", ENV{{DEVTYPE}}==\\"disk\\", $match{rule}{run}"\n'
            f'file=/etc/udev/rules.d/90-storageforge-{base}.rules\n'
            '[ "$(cat "$file" 2>/dev/null)" = "$body" ] && { echo unchanged; exit 0; }\n'
            f'printf "%s\\n" "$body" >"$file"\nudevadm control --reload\nudevadm trigger --action=change --sysname-match={base}\n')},
            'register': 'sf_out', 'changed_when': "'unchanged' not in sf_out.stdout"}
    raise ValueError(k)


class _Literal(str):
    pass


def ansible(conn: Conn, plan: dict) -> str:
    import yaml

    class Dumper(yaml.SafeDumper):
        pass

    class _Unsafe(str):
        pass
    Dumper.add_representer(_Literal, lambda d, s: d.represent_scalar('tag:yaml.org,2002:str', s, style='|'))
    # Ansible renders Jinja2 in every module argument: a path holding {{ lookup('pipe', ...) }} would run a command on
    # the machine running the playbook. !unsafe keeps such a string literal (the playbook's own Jinja is in when:).
    Dumper.add_representer(_Unsafe, lambda d, s: d.represent_scalar('!unsafe', str(s), style='"'))

    def lit(x):
        if isinstance(x, dict):
            return {k: lit(v) for k, v in x.items()}
        if isinstance(x, list):
            return [lit(v) for v in x]
        if isinstance(x, str) and any(m in x for m in ('{{', '{%', '{#')):
            return _Unsafe(x)
        return _Literal(x) if isinstance(x, str) and '\n' in x else x

    plan = normalize(plan)
    hs = hosts(conn)
    plays, ctx, elsewhere = [], {}, []
    for i, t in enumerate(plan['tasks'], 1):
        if t['type'] in CONTROLLER:
            elsewhere.append(f'#   task {i}, {one_line(title(t))}, runs in the StorageForge controller through {t["host"]}: not in this playbook\n')
            continue
        h = find_host(hs, t['host'])
        name = h['name'] if h else t['host']
        c = ctx.setdefault(name, Host(conn, h)) if h else None
        made = _ansible_task(t, c, conn)
        made = made if isinstance(made, list) else [made]
        if plays and plays[-1]['hosts'] == name:
            plays[-1]['tasks'] += made
        else:
            plays.append({'name': f'{plan["name"]} on {name}', 'hosts': name, 'become': True, 'gather_facts': False, 'tasks': made})
    inventory = comments((f'#   {h["name"]} ansible_host={h["ssh_host"]} ansible_user={h["ssh_user"] or "root"}'
                          for h in (find_host(hs, n) for n in dict.fromkeys(p['hosts'] for p in plays)) if h), '')
    head = (f'# StorageForge change plan "{one_line(plan["name"])}" as an Ansible playbook, generated {now_text()}.\n'
            '# Needs the ansible.posix and community.general collections.\n'
            '#   ansible-playbook -i inventory.ini this.yml --check --diff        # look first\n'
            '#   ansible-playbook -i inventory.ini this.yml                       # apply (drive tasks skipped)\n'
            '#   ansible-playbook -i inventory.ini this.yml -e storageforge_destructive=true   # also partition/format/create pools/add devices\n'
            '# Unlike the Bash script, unmount removes the fstab line (a backup is kept) and trash has no "already done" check.\n'
            + ''.join(elsewhere) + '# inventory.ini from the last scans:\n' + (inventory or '#   (no scanned hosts)') + '\n')
    return head + yaml.dump(lit(plays), Dumper=Dumper, sort_keys=False, default_flow_style=False, width=120, allow_unicode=True)


from . import steps_infra  # noqa: E402,F401  (registers its step types, and imports this module)
from . import steps_vm  # noqa: E402,F401  (vm-create, after steps_infra, which sets EXTRA_BASH)
from . import steps_osinstall  # noqa: E402,F401  (os-install, after steps_vm, whose image catalog it reads)
from . import steps_desktop  # noqa: E402,F401  (dux-install and desktop-profile)
from . import steps_clone  # noqa: E402,F401  (packages from another host)
from . import steps_md  # noqa: E402,F401  (mdadm arrays)
from . import steps_pools  # noqa: E402,F401  (vdevs, disk replacements, md growth and LUKS, after steps_md)
from . import steps_network  # noqa: E402,F401  (bonds, addresses, routes and DHCP, in netplan, NetworkManager, networkd or ifupdown)
from . import steps_services  # noqa: E402,F401  (services of another host)
from . import steps_tailscale  # noqa: E402,F401  (joining a tailnet)
from . import rclone  # noqa: E402,F401  (rclone-mount: any rclone backend mounted, rclone crypt on top)
from . import steps_sshca  # noqa: E402,F401  (trusting the SSH CA, and its revocation list)
from . import steps_pqssh  # noqa: E402,F401  (ssh-pq-kex: sshd offers post-quantum key exchange)
from . import steps_tunnels  # noqa: E402,F401  (a Cloudflare Tunnel and a Pangolin site, from a token in the vault)
from . import steps_overlay  # noqa: E402,F401  (joining and leaving NetBird, ZeroTier, Nebula and OpenZiti, after steps_tunnels, whose helpers it uses)
from . import steps_edge  # noqa: E402,F401  (the edge site connector as a compose service, after steps_tunnels, whose helpers it uses)
from . import steps_edgeexit  # noqa: E402,F401  (the edge exit, its resources' checks and certificates, and its forwards on a Proxmox VE host)
from . import steps_edgectl  # noqa: E402,F401  (the edge controller itself, and the deploy's steps run in this controller: CONTROLLER)
from . import steps_kvm  # noqa: E402,F401  (libvirt: snapshots, VM changes, networks, pools, copies)
from . import steps_netconsole  # noqa: E402,F401  (kernel messages over UDP to the controller)
from . import steps_sfnetrules  # noqa: E402,F401  (sfnet-rules: default deny on the StorageForge network, after steps_infra, whose firewall tool it uses)
from . import steps_lockdown  # noqa: E402,F401  (mgmt-lockdown: administration only over the storage network, observe first)
from . import steps_sfnetpath  # noqa: E402,F401  (sfnet-path, sfnet-relay, sfnet-path-drill: the storage network's path probe, relays and drill)
from . import steps_runtime  # noqa: E402,F401  (runtime-install: Docker, Podman, Incus, LXC, libvirt)
from . import steps_secretfile  # noqa: E402,F401  (a vault secret written to a file a service reads)
from . import steps_workloads  # noqa: E402,F401  (compose stacks, LXC containers and Incus instances, after steps_infra, whose firewall tool they use)
from . import steps_proxmox  # noqa: E402,F401  (Proxmox VE guests through qm and pct)
from . import steps_xo  # noqa: E402,F401  (a VM made through Xen Orchestra's API, in the controller: CONTROLLER)
from . import steps_platform  # noqa: E402,F401  (platform API write actions across PVE, PBS, TrueNAS, XO, Dockhand, Portainer, Komodo: CONTROLLER)
from . import steps_truenas  # noqa: E402,F401  (a cloud-init seed on a TrueNAS appliance, over SSH from the controller: CONTROLLER)
from . import steps_dockerd  # noqa: E402,F401  (docker-daemon: the engine's daemon.json and its data directory, after steps_proxmox, whose export head it uses)
from . import steps_vmiso  # noqa: E402,F401  (VMs from installer ISOs)
from . import steps_mac  # noqa: E402,F401  (letting VMs use a folder of disks under SELinux or AppArmor)
from . import steps_toolbox  # noqa: E402,F401  (Toolbox installs and removals, after steps_runtime and steps_workloads, whose helpers they call)
from . import steps_toolbox_b  # noqa: E402,F401  (Caddy routes, bans in CrowdSec and fail2ban, image scans: the 0.5.13 panels)
from . import steps_storage  # noqa: E402,F401  (partition edit/delete, secure wipe/format, secure delete)
from . import steps_archive  # noqa: E402,F401  (lossless ultra-compression archive and safe extraction)
from . import wlmanaged  # noqa: E402  (a warning before a step changes a workload something else manages, after every step it wraps)
wlmanaged.install()
from . import secretstore  # noqa: E402  (a step's vault secret, on the runner's stdin)
EXTRA_BASH.append(secretstore.BASH)
