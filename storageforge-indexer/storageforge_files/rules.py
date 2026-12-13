"""Who may do what, where (the design's *Access rules*): deny by default.

An ordered list of rules; the first that matches decides; none matching is a refusal. The role is checked before any rule, so a rule
never gives a viewer more than reading. The rules apply to the index as well: a folder listing, a search hit or a duplicate is shown
only for paths the person may read. A folder that is not readable itself but holds a readable prefix below is shown as a way down
(its name only), so a person allowed /srv/media can walk to it from /.

    {"action": "allow", "who": ["group:media", "user:alice"], "hosts": ["nas", "media-*"], "paths": ["/srv/media"], "ops": ["read"]}
"""
from __future__ import annotations

import fnmatch
import re

from . import paths

OPS = ('read', 'write', 'delete', 'transfer')
ROLE_OPS = {
    'viewer': frozenset({'read'}),
    'editor': frozenset({'read', 'write', 'delete', 'transfer'}),
    'admin': frozenset({'read', 'write', 'delete', 'transfer'}),
}
WHO = re.compile(r'(user|group):[A-Za-z0-9][A-Za-z0-9._@-]{0,127}|\*')
HOST_PATTERN = re.compile(r'[A-Za-z0-9*?._\[\]-]{1,253}')
MAX_RULES = 1000


class RuleError(ValueError):
    pass


def _strings(rule: dict, key: str) -> list[str]:
    v = rule.get(key)
    if isinstance(v, str):
        v = [v]
    if not isinstance(v, list) or not v or not all(isinstance(x, str) and x for x in v) or len(v) > 100:
        raise RuleError(f'{key}: a list of one to 100 values')
    return v


def validate(rule) -> dict:
    """A rule, normalised, or RuleError saying what is wrong."""
    if not isinstance(rule, dict):
        raise RuleError('a rule is an object')
    unknown = set(rule) - {'action', 'who', 'hosts', 'paths', 'ops', 'note'}
    if unknown:
        raise RuleError(f'unknown fields: {", ".join(sorted(unknown))}')
    action = rule.get('action')
    if action not in ('allow', 'deny'):
        raise RuleError('action is allow or deny')
    who = _strings(rule, 'who')
    for w in who:
        if not WHO.fullmatch(w):
            raise RuleError(f'who: {w!r} is user:NAME, group:NAME or *')
    hosts = _strings(rule, 'hosts')
    for h in hosts:
        if not HOST_PATTERN.fullmatch(h):
            raise RuleError(f'hosts: {h!r} is a host name or a shell-style pattern')
    norm_paths = []
    for p in _strings(rule, 'paths'):
        try:
            norm_paths.append(paths.to_index(paths.check(paths.of_index(p))))
        except paths.PathError as exc:
            raise RuleError(f'paths: {p!r}: {exc}') from None
    ops = _strings(rule, 'ops')
    for o in ops:
        if o not in OPS:
            raise RuleError(f'ops: {o!r} is one of {", ".join(OPS)}')
    out = {'action': action, 'who': who, 'hosts': hosts, 'paths': norm_paths, 'ops': ops}
    note = rule.get('note')
    if note:
        if not isinstance(note, str) or len(note) > 200 or any(ord(c) < 32 for c in note):
            raise RuleError('note: one line of at most 200 characters')
        out['note'] = note
    return out


def _who(rule: dict, user: dict) -> bool:
    for w in rule['who']:
        if w == '*':
            return True
        kind, _, name = w.partition(':')
        if kind == 'user' and name == user.get('username'):
            return True
        if kind == 'group' and name in (user.get('groups') or ()):
            return True
    return False


def _host(rule: dict, host: str) -> bool:
    return any(fnmatch.fnmatchcase(host.lower(), h.lower()) for h in rule['hosts'])


def role_allows(user: dict | None, op: str) -> bool:
    return bool(user and user.get('role') and op in ROLE_OPS.get(user['role'], ()))


TRASH = b'.storageforge-trash'


def in_trash(path: bytes) -> bool:
    """A path in a host's trash (concepts rule 9): old versions of files kept under their own paths' rules, which no rule here reaches
    (the security review of phase 2, M4). A view of the trash, when there is one, applies each file's original path's rules."""
    return TRASH in path.split(b'/')


def decide(rules: list[dict], user: dict | None, host: str, path: bytes, op: str) -> bool:
    """Whether user may do op on host:path. The role first, then the first matching rule; none matching is no."""
    if not role_allows(user, op) or in_trash(path):
        return False
    for r in rules:
        if op in r['ops'] and _who(r, user) and _host(r, host) and any(paths.under(path, paths.of_index(p)) for p in r['paths']):
            return r['action'] == 'allow'
    return False


def _denied_explicitly(rules: list[dict], user: dict, host: str, path: bytes, op: str) -> bool:
    for r in rules:
        if op in r['ops'] and _who(r, user) and _host(r, host) and any(paths.under(path, paths.of_index(p)) for p in r['paths']):
            return r['action'] == 'deny'
    return False


def visibility(rules: list[dict], user: dict | None, host: str, path: bytes) -> str | None:
    """'read' when user may read path, 'way' when it is only a way down to something readable below it, None when neither."""
    if decide(rules, user, host, path, 'read'):
        return 'read'
    if in_trash(path) or not role_allows(user, 'read') or _denied_explicitly(rules, user, host, path, 'read'):
        return None
    for r in rules:
        if r['action'] == 'allow' and 'read' in r['ops'] and _who(r, user) and _host(r, host):
            for p in r['paths']:
                pb = paths.of_index(p)
                if pb != path and paths.under(pb, path):
                    return 'way'
    return None


def hosts_for(rules: list[dict], user: dict | None, names) -> list[str]:
    """The host names, of those given, where some rule could let user read something."""
    if not role_allows(user, 'read'):
        return []
    return [n for n in names if any(r['action'] == 'allow' and 'read' in r['ops'] and _who(r, user) and _host(r, n) for r in rules)]


def text(rule: dict) -> str:
    return (f'{rule["action"]} {", ".join(rule["ops"])} for {", ".join(rule["who"])} on {", ".join(rule["hosts"])} '
            f'under {", ".join(rule["paths"])}' + (f'  ({rule["note"]})' if rule.get('note') else ''))


def read_prefixes(rules: list[dict], user: dict | None, hosts) -> set[bytes]:
    """The path prefixes an allow rule lets user read on any of hosts: where a search may look at all. Deny rules are not
    subtracted here; every result is still decided path by path."""
    if not role_allows(user, 'read'):
        return set()
    return {paths.of_index(p) for r in rules if r['action'] == 'allow' and 'read' in r['ops'] and _who(r, user)
            and any(_host(r, h) for h in hosts) for p in r['paths']}
