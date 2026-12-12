"""A cloud-init template's extra block: raw cloud-config for what the plain fields do not cover, read and checked (design
2026-11-26-cloud-init-templates, CT-03, "The extra block").

load(text) reads it with the PyYAML the controller already has, in the design's ten steps, and gives the mapping and its warnings, or
refuses with ExtraError naming the key and the reason:

    1  size and form     at most 32 KiB of UTF-8 with no NUL; no #include, #cloud-config-archive, #!, MIME or jinja header
    2  events first      no alias, anchor, tag or << merge key, read from the parser's events before any node is made
    3  composing         no duplicate key, every key a string, depth at most 16, at most 5000 nodes, scalars that are strings,
                         integers, booleans or null, and a mapping at the top
    4  field keys        a key a plain field of the template owns
    5  StorageForge's    a key that would replace StorageForge's login or its key, or change how cloud-init merges
    6  calls out         phone_home and reporting: nothing on a host calls back
    7  secrets           a password or a token in the template's text, at any depth
    8  data sources      a key that changes where cloud-init reads from
    9  pulls             configuration management that pulls from a server (the owner's answer 6)
    10 known keys        a key not in cloudinit_keys.KEYS is a warning, since a newer cloud-init may know it
"""
from __future__ import annotations

import difflib

import yaml

from . import cloudinit_keys

MAX_BYTES = 32 * 1024
MAX_DEPTH = 16
MAX_NODES = 5000
HEADERS = ('#include', '#cloud-config-archive', '#!', 'content-type', '## template:', '#cloud-boothook', '#part-handler', '#upstart-job')
TAG = 'tag:yaml.org,2002:'
SCALAR_TAGS = {TAG + t for t in ('str', 'int', 'bool', 'null')}
# step 4: keys the plain fields own, with the field to use instead
FIELD_KEYS = {'users': 'Users', 'ssh_authorized_keys': 'Users', 'hostname': 'Host name', 'fqdn': 'Host name',
              'manage_etc_hosts': 'Host name', 'preserve_hostname': 'Host name', 'packages': 'Packages',
              'package_update': 'Packages', 'package_upgrade': 'Packages', 'write_files': 'Files', 'bootcmd': 'Commands',
              'runcmd': 'Commands', 'mounts': 'Disks', 'swap': 'Disks', 'growpart': 'Disks', 'timezone': 'Time and language',
              'locale': 'Time and language', 'ntp': 'Time and language', 'power_state': 'When done'}
# step 5. user and system_info go beyond the design's list: each can change the default user cloud-init makes, StorageForge's login
LOGIN_KEYS = ('disable_root', 'ssh_pwauth', 'ssh_deletekeys', 'ssh_keys', 'ssh_genkeytypes', 'chpasswd', 'merge_how', 'merge_type',
              'user', 'system_info')
CALL_KEYS = ('phone_home', 'reporting')                                                           # step 6
SECRET_KEYS = ('password', 'passwd', 'hashed_passwd', 'plain_text_passwd')                        # step 7, at any depth
SECRET_TOP = ('ubuntu_pro', 'ubuntu_advantage', 'landscape')
SOURCE_KEYS = ('datasource', 'datasource_list', 'cloud_init_modules', 'cloud_config_modules', 'cloud_final_modules')   # step 8
PULL_KEYS = ('ansible', 'puppet', 'chef', 'salt_minion', 'mcollective')                          # step 9


class ExtraError(ValueError):
    """The extra block is refused: the message names the key, or the line, and the reason."""


def _secretish(key: str) -> bool:
    from . import changes  # noqa: F401  here, not at the top, and first: changes imports the steps, steps_workloads among them
    from .steps_workloads import SECRETISH
    return bool(SECRETISH.search(key))


def _form(text: str) -> None:
    if not isinstance(text, str):
        raise ExtraError('extra: the block is text')
    if len(text.encode('utf-8', 'surrogatepass')) > MAX_BYTES:
        raise ExtraError(f'extra: the block is over {MAX_BYTES // 1024} KiB')
    if '\0' in text:
        raise ExtraError('extra: the block holds a NUL character')
    try:
        text.encode('utf-8')
    except UnicodeEncodeError:
        raise ExtraError('extra: the block is not UTF-8 text') from None
    first = text.lstrip('\ufeff').split('\n', 1)[0].strip()
    low = first.lower()
    for h in HEADERS:
        if low.startswith(h):
            raise ExtraError(f'extra: line 1 is {first[:40]!r}, which makes cloud-init fetch, run or template something outside the '
                             'renderer: the block is cloud-config only, with #cloud-config or nothing on its first line')
    for n, line in enumerate(text.split('\n'), 1):
        if line.lower().startswith('content-type:') or line.startswith('## template:'):
            raise ExtraError(f'extra: line {n} is a MIME or jinja header: the block is cloud-config only')


def _events(text: str) -> None:
    try:
        for ev in yaml.parse(text, Loader=yaml.SafeLoader):
            line = (ev.start_mark.line + 1) if ev.start_mark else 0
            if isinstance(ev, yaml.AliasEvent):
                raise ExtraError(f'extra: line {line} uses an alias (*{ev.anchor}): aliases are refused, so the block cannot grow when it is written out')
            anchor = getattr(ev, 'anchor', None)
            if anchor is not None:
                raise ExtraError(f'extra: line {line} sets an anchor (&{anchor}): anchors and aliases are refused')
            tag = getattr(ev, 'tag', None)
            if tag is not None:         # the parser sets a tag only where the text writes one
                raise ExtraError(f'extra: line {line} has the tag {tag}: tags are refused, a value is a string, a whole number, yes or '
                                 'no, or nothing')
            if isinstance(ev, yaml.ScalarEvent) and ev.value == '<<' and ev.style is None:
                raise ExtraError(f'extra: line {line} uses the merge key <<: write the keys out')
    except yaml.YAMLError as e:
        raise ExtraError(f'extra: not YAML: {_why(e)}') from None


def _why(e: yaml.YAMLError) -> str:
    mark = getattr(e, 'problem_mark', None)
    where = f'line {mark.line + 1}: ' if mark is not None else ''
    return where + (getattr(e, 'problem', None) or str(e).splitlines()[0])


def _compose(text: str):
    try:
        node = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as e:
        raise ExtraError(f'extra: not YAML: {_why(e)}') from None
    if node is None:
        return None
    count = 0
    stack = [(node, 1)]
    while stack:
        n, depth = stack.pop()
        count += 1
        line = n.start_mark.line + 1
        if depth > MAX_DEPTH:
            raise ExtraError(f'extra: line {line} is nested deeper than {MAX_DEPTH}')
        if count > MAX_NODES:
            raise ExtraError(f'extra: the block has more than {MAX_NODES} values')
        if isinstance(n, yaml.MappingNode):
            seen = set()
            for k, v in n.value:
                if not isinstance(k, yaml.ScalarNode) or k.tag != TAG + 'str':
                    shown = k.value if isinstance(k, yaml.ScalarNode) else '?'
                    raise ExtraError(f'extra: line {k.start_mark.line + 1}: the key {shown!r} is not read as text (YAML reads yes, on and '
                                     'numbers as other things): quote it')
                if k.value in seen:
                    raise ExtraError(f'extra: line {k.start_mark.line + 1}: {k.value} is set twice')
                seen.add(k.value)
                stack.append((v, depth + 1))
        elif isinstance(n, yaml.SequenceNode):
            stack.extend((v, depth + 1) for v in n.value)
        elif n.tag not in SCALAR_TAGS:
            raise ExtraError(f'extra: line {line}: {n.value!r} is read as {n.tag.rsplit(":", 1)[-1]}: a value is a string, a whole number, '
                             'yes or no, or nothing (quote it to keep it text)')
    if not isinstance(node, yaml.MappingNode):
        raise ExtraError('extra: the block is a mapping of cloud-config keys')
    return node


def _walk(value, path=()):
    """Every (path, key) of a mapping at any depth."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield path + (k,), k
            yield from _walk(v, path + (k,))
    elif isinstance(value, list):
        for v in value:
            yield from _walk(v, path)


def load(text: str) -> tuple[dict, list[str]]:
    """The extra block as a mapping, and its warnings. ExtraError, a ValueError, names the first refusal."""
    if text is None or not str(text).strip():
        return {}, []
    _form(text)
    _events(text)
    if _compose(text) is None:
        return {}, []
    doc = yaml.safe_load(text)
    if not doc:
        return {}, []
    for key in doc:
        if key in FIELD_KEYS:
            raise ExtraError(f'extra: {key} is a field of this template ({FIELD_KEYS[key]}): put it there, so the preview and the '
                             'comparison of versions show it')
        if key in LOGIN_KEYS:
            raise ExtraError(f'extra: {key} would change the controller\'s login account, its key, or how cloud-init merges what '
                             'the controller writes: the login comes from each VM step')
        if key in CALL_KEYS:
            raise ExtraError(f'extra: {key} makes the VM call an address at first boot. What the controller makes keeps working with the '
                             'controller gone, and nothing on a host calls back to it')
        if key in SECRET_TOP:
            raise ExtraError(f'extra: {key} carries a token in the template\'s text, where everyone who reads the template sees it')
        if key in SOURCE_KEYS:
            raise ExtraError(f'extra: {key} changes where cloud-init reads its configuration from, or which of its modules run: '
                             'the controller keeps that')
        if key in PULL_KEYS:
            raise ExtraError(f'extra: {key} makes the VM pull its configuration from another server, so it depends on that server: '
                             'use the template\'s commands and files, or a plan step after the VM is made')
    for path, key in _walk(doc):
        if key in SECRET_KEYS or _secretish(key):
            where = '.'.join(str(p) for p in path)
            raise ExtraError(f'extra: {where} sets a password or a secret in the template\'s text, where everyone who reads the template '
                             'sees it: give the user a password from the vault instead')
    warns = []
    for key in doc:
        if key not in cloudinit_keys.KEYS:
            near = difflib.get_close_matches(key, sorted(cloudinit_keys.KEYS), n=1)
            warns.append(f'extra: cloud-init would ignore {key}' + (f' (did you mean {near[0]}?)' if near else '') +
                         ', unless the image has a newer cloud-init that knows it')
    return doc, warns
