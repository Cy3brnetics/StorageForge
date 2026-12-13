"""Which StorageForge this is, and whether the git repository it is released from has a newer one.

    STORAGEFORGE_UPDATE_URL=https://github.com/Cy3brnetics/StorageForge.git      (or a Forgejo, Gitea or GitLab on the LAN)

A release is a tag in that repository, one series of them for each of the five branches, its channel:

    main        vX.Y.Z  or vX.Y.Z.N
    mcp         vX.Y.Z-mcp        (and vX.Y.Z.N-mcp)
    proxy       vX.Y.Z-proxy
    mcp-proxy   vX.Y.Z-mcp-proxy
    sf-files    vX.Y.Z-sf-files

STORAGEFORGE_UPDATE_CHANNEL says which one this installation follows (main when unset; install.sh writes the branch it installed),
and only that channel's releases are offered: an installation of the mcp branch is never told about a release of main. The server asks the repository for its list of tags, the same
request `git ls-remote` makes over http, a few minutes after it starts and every six hours after. It sends nothing about this
installation, and it is off until the address is set: StorageForge calls nothing on its own.

This module only reads and tells: a newer tag is a notification and a line beside the name in the header. It never installs
anything. The web application runs in a container with a read-only root and no way to reach Docker, and stays that way. What
installs a release is on the Docker host: `docker/update.sh` and its timer, or the stack manager the installation is run by.
docs/operations.md "Updates".
"""
from __future__ import annotations

import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__, tlspeers

SOURCE_ENV = 'STORAGEFORGE_UPDATE_URL'
CHANNEL_ENV = 'STORAGEFORGE_UPDATE_CHANNEL'
CHANNELS = ('main', 'mcp', 'proxy', 'mcp-proxy', 'sf-files')      # the five maintained branches; a tag's suffix is one of these, or none for main
INTERVAL = 6 * 3600
FIRST_AFTER = 120
MAX_ANSWER = 4 * 1024 * 1024          # a repository with tens of thousands of refs is not this one
# Release tags only, of any channel: `v0.5.5-rc1`, `v0.7.0-nightly`, `nightly` and the like are not offered to anyone.
TAG_RE = re.compile(rb'^(?:0000)?[0-9a-f]{4}[0-9a-f]{40,64} refs/tags/(v\d{1,5}(?:\.\d{1,5}){2,3})(?:-(mcp-proxy|mcp|proxy|sf-files))?(\^\{\})?$', re.MULTILINE)
RELEASE_RE = re.compile(r'v(\d{1,5}(?:\.\d{1,5}){2,3})(?:-(mcp-proxy|mcp|proxy|sf-files))?', re.ASCII)
VERSION_RE = re.compile(r'v?(\d{1,5}(?:\.\d{1,5}){2,3})')

_lock = threading.Lock()
_state: dict = {'latest': None, 'checked_at': None, 'error': None}


class UpdateCheckError(RuntimeError):
    pass


def as_numbers(version: str) -> tuple[int, ...]:
    """'v0.5.4.1' → (0, 5, 4, 1), and '0.5.4' → (0, 5, 4, 0), so the two compare."""
    m = VERSION_RE.fullmatch(version) if isinstance(version, str) else None
    if not m:
        raise ValueError(f'not a release version: {version!r}')
    parts = tuple(int(p) for p in m.group(1).split('.'))
    return parts + (0,) * (4 - len(parts))


def tag_channel(tag: str) -> tuple[str, str] | None:
    """'v0.7.0-mcp' → ('0.7.0', 'mcp'), 'v0.7.0.1' → ('0.7.0.1', 'main'); None for a tag that is no release of any channel."""
    m = RELEASE_RE.fullmatch(tag) if isinstance(tag, str) else None
    return (m.group(1), m.group(2) or 'main') if m else None


def releases(advertisement: bytes, channel: str = 'main') -> list[str]:
    """The release versions of one channel in a repository's answer to `info/refs?service=git-upload-pack`, oldest first."""
    want = None if channel == 'main' else channel.encode()
    found = {m.group(1).decode()[1:] for m in TAG_RE.finditer(advertisement.replace(b'\x00', b'\n')) if m.group(2) == want}
    return sorted(found, key=as_numbers)


def channel() -> str:
    """The channel this installation follows: STORAGEFORGE_UPDATE_CHANNEL, main when unset. Another value is refused, never read as main."""
    name = (os.environ.get(CHANNEL_ENV) or '').strip() or 'main'
    if name not in CHANNELS:
        raise UpdateCheckError(f'{CHANNEL_ENV} must be one of {", ".join(CHANNELS)}, not {name[:40]!r}')
    return name


def source() -> str | None:
    """The repository address, or None when checking is off. An address with a password in it is refused: it would be shown."""
    url = (os.environ.get(SOURCE_ENV) or '').strip()
    if not url:
        return None
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ('http', 'https') or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise UpdateCheckError(f'{SOURCE_ENV} must be an http or https address of a git repository, with no user name or password in it')
    return url.rstrip('/')


def fetch(url: str, follow: str = 'main') -> list[str]:
    """Ask the repository for its tags. The request goes out the way alerts do: resolved once, never to this container or a
    link-local address, and never following a redirect."""
    from . import alerts
    request = urllib.request.Request(url + '/info/refs?service=git-upload-pack', headers={'User-Agent': 'git/2.0 (StorageForge)', 'Accept': '*/*'})
    try:
        alerts._check_target(url)
        host = urllib.parse.urlsplit(url).hostname or ''
        # the connection is recorded as the release check's, for the crypto inventory (tlspeers.py)
        with tlspeers.using('self-update', 'selfupdate', f'release check ({host})'), alerts._opener.open(request, timeout=15) as answer:
            kind = answer.headers.get('Content-Type', '')
            body = answer.read(MAX_ANSWER + 1)
    except urllib.error.HTTPError as exc:
        raise UpdateCheckError(f'the repository answered HTTP {exc.code}' + (': it is private, or the address is wrong' if exc.code in (401, 403, 404) else '')) from None
    except (OSError, ValueError) as exc:
        raise UpdateCheckError(f'the repository could not be reached: {exc}'[:300]) from None
    if 'git-upload-pack-advertisement' not in kind:
        raise UpdateCheckError('what answered at that address is not a git repository')
    if len(body) > MAX_ANSWER:
        raise UpdateCheckError('the repository lists more than is read here')
    return releases(body, follow)


def check() -> dict:
    """One check, now. The result is kept for status() and problems(); a failed check keeps the last answer and says why it failed."""
    try:
        url = source()
        if url is None:
            return status()
        follow = channel()
        found = fetch(url, follow)
        with _lock:
            _state.update(latest=found[-1] if found else None, checked_at=time.time(),
                          error=None if found else f'the repository has no release tags for {follow}')
    except UpdateCheckError as exc:
        with _lock:
            _state.update(error=str(exc), failed_at=time.time())
    return status()


def status() -> dict:
    """What /api/version answers."""
    try:
        url, wrong = source(), None
    except UpdateCheckError as exc:
        url, wrong = None, str(exc)
    try:
        follow = channel()
    except UpdateCheckError as exc:
        follow, wrong = None, wrong or str(exc)
    with _lock:
        latest, checked, error = _state['latest'], _state['checked_at'], wrong or _state['error']
    behind = bool(latest) and as_numbers(latest) > as_numbers(__version__)
    return {'version': __version__, 'channel': follow, 'checking': url is not None, 'source': urllib.parse.urlsplit(url).hostname if url else None,
            'latest': latest, 'update_available': behind, 'checked_at': checked, 'error': error}


def problems() -> dict:
    """A newer release is a notification until this is that release. A check that keeps failing is one too, because an
    installation that cannot see releases looks exactly like one that is up to date."""
    s = status()
    if s['update_available']:
        which = s['latest'] if s['channel'] in (None, 'main') else f'{s["latest"]} ({s["channel"]})'
        return {'update-available': ('update-available', 'storageforge', f'Version {which} is released',
                                     f'This is {s["version"]}. Read the changelog for what it fixes; docs/operations.md "Updates" has how it is installed', 'warn')}
    with _lock:
        failing_since = _state.get('failed_at') if _state['error'] else None
        last_good = _state['checked_at']
    if s['checking'] and s['error'] and failing_since and (last_good is None or failing_since - last_good > 2 * INTERVAL):
        return {'update-check': ('update-check', 'storageforge', 'Releases cannot be checked', s['error'], 'warn')}
    return {}


def run(stop: threading.Event | None = None, wake=None):
    """The server's thread: a first check soon after start, then one every INTERVAL. `wake()` is called when the answer changed."""
    stop = stop or threading.Event()
    if stop.wait(FIRST_AFTER):
        return
    while True:
        before = status()
        after = check()
        if wake and (before['latest'], bool(before['error'])) != (after['latest'], bool(after['error'])):
            wake()
        if stop.wait(INTERVAL):
            return
