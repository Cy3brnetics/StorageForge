"""The adapter of each backup tool a backup job runs: restic, Borg and Kopia (design 2026-11-27-backup-tools-design, BK-03).

One job model, one adapter per tool. For each tool this module holds what differs: the words of each command (init, backup, retention,
check, snapshot listing, browse and restore), the versions it accepts, the kinds of repository it can reach, the credential names each
backend may set, how retention and the check map onto its flags, the shape of a snapshot id, and the parsers of what it prints. The Bash
that runs the same commands inside storageforge-job (BASH, the bk_* functions) is built from these tables, so the two cannot drift: a
keep flag, a credential name or a snapshot id rule is written once, here.

Its callers: the backup method (moves.normalize and the step check, BK-04), the jobs deploy and storageforge-job, which carries BASH whole
(jobs.specs, jobscript.JOB_SCRIPT, BK-05), and the actions (BK-10).

What never leaves the controller as a word: a repository key or a credential. A job's conf holds the names of its vault secrets and
plain settings only. The key is a root-only file the tool reads by itself (restic RESTIC_PASSWORD_FILE, Borg BORG_PASSCOMMAND) or
that storageforge-job puts into the tool's environment (Kopia's KOPIA_PASSWORD, which has no file option); the credentials are NAME=value
lines of a root-only file, read line by line and never sourced, and only names on the list of the job's tool and backend are exported,
into the tool's own process. Every value a person typed reaches a command as one word: a path is absolute, so it never reads as an
option, an exclude rule goes into a file, and a backend address is one --flag=value word or an environment value.

Facts the lab (BK-15) still has to prove are marked 'the lab confirms' where they are used.
"""
from __future__ import annotations

import datetime as dt
import json
import posixpath
import re
import shlex
from pathlib import Path

from . import digits, hostdoc, names

TOOLS = ('restic', 'borg', 'kopia')
KINDS = ('local', 'host', 'backend')
BACKENDS = {'restic': ('s3', 'b2', 'azure', 'gs', 'swift', 'rest', 'rclone'),
            'borg': (),
            'kopia': ('s3', 'b2', 'azure', 'gcs', 'webdav', 'rclone')}
BORG_BACKEND = ('Borg reaches a folder or another host over SSH only: use restic or Kopia for S3, B2 or a REST server, '
                'or a StorageForge host as the repository')
KOPIA_APPEND_ONLY = 'Kopia cannot keep an append-only repository here: rclone serve sftp has no append-only mode. Use restic or Borg for that'
APPEND_ONLY_KIND = 'append-only needs a repository on another StorageForge host, whose server refuses deletes'

# the environment names a backend may set from the vault. Nothing else: no step sets LD_PRELOAD, PATH or BORG_RSH this way
CREDENTIALS = {
    ('restic', 's3'): ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN'),
    ('restic', 'b2'): ('B2_ACCOUNT_ID', 'B2_ACCOUNT_KEY'),
    ('restic', 'azure'): ('AZURE_ACCOUNT_NAME', 'AZURE_ACCOUNT_KEY', 'AZURE_ACCOUNT_SAS'),
    ('restic', 'gs'): ('GOOGLE_APPLICATION_CREDENTIALS',),
    ('restic', 'swift'): ('OS_USERNAME', 'OS_PASSWORD', 'OS_APPLICATION_CREDENTIAL_ID', 'OS_APPLICATION_CREDENTIAL_SECRET'),
    ('restic', 'rest'): ('RESTIC_REST_USERNAME', 'RESTIC_REST_PASSWORD'),
    ('restic', 'rclone'): ('RCLONE_CONFIG_SECRET',),
    ('kopia', 's3'): ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN'),
    ('kopia', 'b2'): ('B2_KEY_ID', 'B2_KEY'),
    ('kopia', 'azure'): ('AZURE_STORAGE_ACCOUNT', 'AZURE_STORAGE_KEY', 'AZURE_STORAGE_SAS_TOKEN'),
    ('kopia', 'gcs'): ('GOOGLE_APPLICATION_CREDENTIALS',),
    ('kopia', 'webdav'): ('KOPIA_WEBDAV_USERNAME', 'KOPIA_WEBDAV_PASSWORD'),      # which Kopia flags read the environment: the lab confirms
    ('kopia', 'rclone'): ('RCLONE_CONFIG_SECRET',),
}
# these two are files, not environment values: the secret is written to the job's own root-only file, and the tool is told its path
FILE_CREDENTIALS = {'GOOGLE_APPLICATION_CREDENTIALS': 'gcs.json', 'RCLONE_CONFIG_SECRET': 'rclone.conf'}
MAX_CREDENTIALS = 8

KEEP = ('last', 'hourly', 'daily', 'weekly', 'monthly', 'yearly')
KEEP_MAX = 9999
KEEP_FLAGS = {'restic': {k: f'--keep-{k}' for k in KEEP},
              'borg': {k: f'--keep-{k}' for k in KEEP},
              'kopia': {'last': '--keep-latest', 'hourly': '--keep-hourly', 'daily': '--keep-daily', 'weekly': '--keep-weekly',
                        'monthly': '--keep-monthly', 'yearly': '--keep-annual'}}
# Kopia always has a retention policy (its defaults keep 10 latest, 48 hourly...), so 'keep everything' is a latest count no job reaches
KOPIA_KEEP_ALL = 1000000000
PRUNES = ('with-retention', 'weekly')
CHECKS = ('none', 'weekly', 'monthly')
COMPRESSION = {'restic': ('auto', 'max', 'off'), 'borg': ('lz4', 'zstd,3', 'zstd,10', 'none'), 'kopia': ('none', 'zstd', 's2-default')}
KEY_MODES = ('file', 'run')

# a snapshot as each tool names it. Borg's archives are sf-<job>.<time>: a dot, which no job id holds, so the archives of job p1-s1 never
# match the glob of job p1 (sf-p1.*), as they would with a dash
JOB_ID = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')                   # what storageforge-job's idok allows
ARCHIVE_TIME = '%Y-%m-%dT%H:%M:%S'
SNAPSHOT_ID = {'restic': re.compile(r'[0-9a-f]{8,64}'),
               'borg': re.compile(r'sf-[a-z0-9][a-z0-9-]{0,62}\.[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'),
               'kopia': re.compile(r'k?[0-9a-f]{16,64}')}
LIST_MAX = 2000                                                    # entries a browse shows of one folder

# versions: (lowest, below). restic 0.14 brought repository format 2 with compression; Borg 2 is another command line and format
FLOORS = {'restic': ((0, 14), None), 'borg': ((1, 2), (2,)), 'kopia': (None, None)}
REST_CREDENTIALS_FLOOR = (0, 17)                                   # RESTIC_REST_USERNAME and _PASSWORD; before it only the URL held them

PATH_RE = re.compile(r'/[^\0\n]*')
KEY_FILE_RE = re.compile(r'/[A-Za-z0-9._+@:/-]{1,250}')                # the host's own password file of a backup taken over
EXCLUDE_RE = re.compile(r'[^\0\n]{1,400}')
SNAP_HOST = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,252}')       # restic --host and Kopia's host name: no colon, which ends Kopia's user@host
REPO_HOST = re.compile(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}|\[[0-9A-Fa-f:.]{2,45}\]')
# a backend's plain address: bucket and prefix, endpoint, container, REST URL, rclone remote and path. No space, quote or line break,
# never a leading dash; credentials in a URL are refused apart (where_refusal)
BACKEND_WHERE = re.compile(r'[A-Za-z0-9_./][A-Za-z0-9_./:@+=~%,-]{0,299}')

ETC, VAR, CACHE = '/etc/storageforge', '/var/lib/storageforge', '/var/cache/storageforge'
DEPLOY_USER = 'storageforge-deploy'


def kopia_pin() -> str:
    """The Kopia version the Toolbox installs (catalog/kopia.yaml), the one version a Kopia job accepts."""
    text = (Path(__file__).parent / 'catalog' / 'kopia.yaml').read_text()
    m = re.search(r'^app_version:\s*([0-9][0-9.]*)\s*$', text, re.M)
    return m[1] if m else ''


# ── what a tool can reach ───────────────────────────────────────────
def target_refusal(tool: str, kind: str, backend: str | None = None) -> str | None:
    """Why this tool cannot use this kind of repository, or None when it can."""
    if tool not in TOOLS:
        return f'tool must be one of {", ".join(TOOLS)}'
    if kind not in KINDS:
        return f'repository kind must be one of {", ".join(KINDS)}'
    if kind == 'backend':
        if not BACKENDS[tool]:
            return BORG_BACKEND
        if backend not in BACKENDS[tool]:
            return f'{tool} reaches these backends: {", ".join(BACKENDS[tool])}'
    return None


def append_only_refusal(tool: str, kind: str) -> str | None:
    if tool == 'kopia':
        return KOPIA_APPEND_ONLY
    if kind != 'host':
        return APPEND_ONLY_KIND
    return None


def credential_refusal(tool: str, backend: str | None, env: str) -> str | None:
    allowed = CREDENTIALS.get((tool, backend or ''), ())
    if env in allowed:
        return None
    if not allowed:
        return f'{tool} takes no credentials for this repository'
    return f'{env!s:.64} is not a credential {tool} takes for {backend}: use one of {", ".join(allowed)}'


def parse_version(tool: str, text: str) -> tuple[int, ...] | None:
    """The version in what 'restic version', 'borg --version' or 'kopia --version' printed (the Toolbox reading keeps its first line),
    or None when there is none to read."""
    if not isinstance(text, str):
        return None
    first = text.strip().splitlines()[0] if text.strip() else ''
    m = re.search(r'(?<![0-9.])v?([0-9]{1,4})\.([0-9]{1,4})(?:\.([0-9]{1,6}))?', first)
    if not m:
        return None
    return tuple(int(x) for x in m.groups() if x is not None)


def version_refusal(tool: str, text: str | None, backend: str | None = None, kind: str | None = None) -> str | None:
    """Why the version a host has of this tool is not one a backup job accepts, or None. text is the tool's version line."""
    if tool not in TOOLS:
        return f'tool must be one of {", ".join(TOOLS)}'
    if not text:
        return f'{tool} is not installed'
    v = parse_version(tool, text)
    if v is None:
        return f'cannot read the version of {tool} from {text.strip()[:60]!r}'
    shown = '.'.join(map(str, v))
    if tool == 'kopia':
        pin = kopia_pin()
        if shown != pin:
            return f'Kopia {shown} is not the version StorageForge proves ({pin}): install it from the Toolbox'
        return None
    low, below = FLOORS[tool]
    if low and v < low:
        return f'{tool} {shown} is older than {".".join(map(str, low))}, the oldest a backup job runs'
    if below and v[:len(below)] >= below:
        return f'{tool} {shown} is not supported: backup jobs run {tool} {".".join(map(str, low))} up to the 1.x series'
    if tool == 'restic' and kind == 'backend' and backend == 'rest' and v < REST_CREDENTIALS_FLOOR:
        return (f'restic {shown} reads a REST server\'s password only from the URL, where it would be on a command line: '
                'it needs restic 0.17 or newer')
    return None


# ── a backend's address ─────────────────────────────────────────────
def where_refusal(tool: str, backend: str, where: str) -> str | None:
    """Why this backend address cannot be used, or None. It is plain text a person typed: never a credential."""
    w = where if isinstance(where, str) else ''
    if not BACKEND_WHERE.fullmatch(w):
        return 'a backend address has no spaces, quotes or line breaks and does not start with a dash'
    if '://' in w:
        authority = w.split('://', 1)[1].split('/', 1)[0]
        if '@' in authority:
            return 'the address holds a user or password: put the password in the vault and name it as a credential'
    if backend == 'rest' or backend == 'webdav':
        if not re.match(r'https?://[^/]', w):
            return f'a {backend} address is a URL, http:// or https://'
    elif backend == 's3':
        if not re.fullmatch(r'(?:https?://)?[^/]+/[^/]+(?:/.*)?', w):
            return 'an S3 address is ENDPOINT/BUCKET or ENDPOINT/BUCKET/PREFIX, such as s3.amazonaws.com/photos/nas01'
    elif backend == 'rclone':
        if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*:.*', w):
            return 'an rclone address is REMOTE:PATH'
    elif backend in ('b2', 'azure', 'gs', 'gcs', 'swift'):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*(?::.*)?', w):
            return f'a {backend} address is BUCKET or BUCKET:PREFIX'
    return None


def restic_repository(backend: str, where: str) -> str:
    """restic's repository word for a backend: s3:ENDPOINT/BUCKET/PREFIX, b2:BUCKET:PREFIX, rest:URL, rclone:REMOTE:PATH..."""
    return f'{backend}:{where}'


def kopia_storage(backend: str, where: str, file_paths: dict | None = None) -> list[str]:
    """Kopia's storage words for 'repository create|connect': the backend and one --flag=value word per part of the address."""
    file_paths = file_paths or {}
    if backend == 's3':
        tls = not where.startswith('http://')
        rest = where.split('://', 1)[1] if '://' in where else where
        endpoint, _, path = rest.partition('/')
        bucket, _, prefix = path.partition('/')
        out = ['s3', f'--bucket={bucket}', f'--endpoint={endpoint}']
        if prefix.strip('/'):
            out.append(f'--prefix={prefix.strip("/")}/')
        if not tls:
            out.append('--disable-tls')
        return out
    if backend in ('b2', 'azure', 'gcs'):
        name, _, prefix = where.partition(':')
        out = [backend, f'--{"container" if backend == "azure" else "bucket"}={name}']
        if prefix.strip('/'):
            out.append(f'--prefix={prefix.strip("/")}/')
        if backend == 'gcs' and file_paths.get('GOOGLE_APPLICATION_CREDENTIALS'):
            out.append(f'--credentials-file={file_paths["GOOGLE_APPLICATION_CREDENTIALS"]}')
        return out
    if backend == 'webdav':
        return ['webdav', f'--url={where}']
    if backend == 'rclone':
        return ['rclone', f'--remote-path={where}']
    raise ValueError(f'Kopia has no backend {backend}')


# ── a job, as the adapter takes it ─────────────────────────────────
def _path(p, what: str) -> str:
    p = str(p or '').strip()
    if not PATH_RE.fullmatch(p) or '/../' in p + '/' or '/./' in p + '/':
        raise ValueError(f'{what} must be an absolute path without .. or line breaks')
    return posixpath.normpath(p)


def validate(job: dict) -> dict:
    """The adapter's input, checked and with its defaults: a ValueError with the reason for the first thing wrong.

    id, tool, kind, src (the folder backed up), host (the name snapshots carry), key_secret (or key_file: the path of the host's own
    password file, for a backup taken over), and by kind: repo (local and host),
    repo_host and repo_port (host), backend, where and credentials [{env, secret}] (backend). Optional: keep {last..yearly}, prune,
    check, check_data, compression, one_fs, excludes, append_only, key_mode, and of: the job whose snapshots this one's retention looks
    at, for the retention job an append-only repository's host runs (BK-08); it is the job itself when not given."""
    j = dict(job)
    if not JOB_ID.fullmatch(str(j.get('id') or '')):
        raise ValueError('a job id is lower-case letters, digits and dashes')
    j['of'] = j.get('of') or j['id']
    if not JOB_ID.fullmatch(str(j['of'])):
        raise ValueError('the job a retention looks at is named by its job id')
    tool, kind = j.get('tool'), j.get('kind') or 'local'
    why = target_refusal(tool, kind, j.get('backend'))
    if why:
        raise ValueError(why)
    j['kind'] = kind
    j['src'] = _path(j.get('src'), 'the folder to back up')
    if not SNAP_HOST.fullmatch(str(j.get('host') or '')):
        raise ValueError('the host name snapshots carry is letters, digits, dots, dashes and underscores')
    if j.get('key_file'):        # a backup taken over (BK-13): the host's own root-only password file, named by path, never read here
        if j.get('key_secret'):
            raise ValueError('the repository key is a vault secret or the host\'s own password file, not both')
        j['key_file'] = _path(j['key_file'], 'the host\'s own password file')
        if not KEY_FILE_RE.fullmatch(j['key_file']):      # Borg reads it through BORG_PASSCOMMAND, which Borg splits into words
            raise ValueError('the host\'s own password file is a path of letters, digits and . _ - + @ : only, without spaces or quotes')
        j['key_secret'] = None
        if (j.get('key_mode') or 'file') != 'file':
            raise ValueError('a key kept in the host\'s own password file stays on the host: it is not released at each run')
        if j.get('append_only'):
            raise ValueError('append-only runs the retention on the repository host, which needs the repository key from the vault: '
                             'the host\'s own password file is not there')
    else:
        j.pop('key_file', None)
        if not names.SECRET.fullmatch(str(j.get('key_secret') or '')):
            raise ValueError('the repository key is the name of a vault secret')
    if kind in ('local', 'host'):
        j['repo'] = _path(j.get('repo'), 'the repository folder')
        if kind == 'local' and (j['repo'] == j['src'] or j['repo'].startswith(j['src'].rstrip('/') + '/')):
            raise ValueError('the repository folder cannot be the folder backed up or inside it')
        j['backend'], j['where'], j['credentials'] = None, None, []
    if kind == 'host':
        if not REPO_HOST.fullmatch(str(j.get('repo_host') or '')):
            raise ValueError('the repository host is a host name or address')
        port = j.get('repo_port') or 22
        if not isinstance(port, int) or not 0 < port < 65536:
            raise ValueError('the repository host port is a number from 1 to 65535')
        j['repo_port'] = port
    else:
        j['repo_host'], j['repo_port'] = None, None
    if kind == 'backend':
        j['repo'] = None
        why = where_refusal(tool, j['backend'], j.get('where'))
        if why:
            raise ValueError(why)
        creds = j.get('credentials') or []
        if not isinstance(creds, list) or len(creds) > MAX_CREDENTIALS:
            raise ValueError(f'at most {MAX_CREDENTIALS} credentials')
        seen = set()
        for c in creds:
            env, secret = (c or {}).get('env'), (c or {}).get('secret')
            why = credential_refusal(tool, j['backend'], env)
            if why:
                raise ValueError(why)
            if not names.SECRET.fullmatch(str(secret or '')):
                raise ValueError(f'the credential {env} is the name of a vault secret')
            if env in seen:
                raise ValueError(f'the credential {env} is named twice')
            seen.add(env)
        j['credentials'] = [{'env': c['env'], 'secret': c['secret']} for c in creds]
    keep = j.get('keep') or {}
    if not isinstance(keep, dict) or set(keep) - set(KEEP):
        raise ValueError(f'retention keeps {", ".join(KEEP)}')
    j['keep'] = {}
    for k in KEEP:
        v = keep.get(k) or 0
        if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v <= KEEP_MAX:
            raise ValueError(f'keep {k} is a number from 0 to {KEEP_MAX}')
        j['keep'][k] = v
    j['prune'] = j.get('prune') or 'with-retention'
    if j['prune'] not in PRUNES:
        raise ValueError(f'prune is one of {", ".join(PRUNES)}')
    j['check'] = j.get('check') or 'weekly'
    if j['check'] not in CHECKS:
        raise ValueError(f'check is one of {", ".join(CHECKS)}')
    cd = j.get('check_data') or 0
    if not isinstance(cd, int) or isinstance(cd, bool) or not 0 <= cd <= 100:
        raise ValueError('the share of data the check reads is a percentage, 0 to 100')
    j['check_data'] = cd
    if j.get('compression') and j['compression'] not in COMPRESSION[tool]:
        raise ValueError(f'{tool} compression is one of {", ".join(COMPRESSION[tool])}')
    j['compression'] = j.get('compression') or None
    excludes = j.get('excludes') or []
    if not isinstance(excludes, list) or any(not isinstance(x, str) or not EXCLUDE_RE.fullmatch(x) for x in excludes):
        raise ValueError('an exclude rule is one line of at most 400 characters')
    j['excludes'] = list(excludes)
    j['one_fs'] = bool(j.get('one_fs'))
    j['append_only'] = bool(j.get('append_only'))
    if j['append_only']:
        why = append_only_refusal(tool, kind)
        if why:
            raise ValueError(why)
    j['key_mode'] = j.get('key_mode') or 'file'
    if j['key_mode'] not in KEY_MODES:
        raise ValueError(f'the key mode is one of {", ".join(KEY_MODES)}')
    return j


def keeps_all(job: dict) -> bool:
    return not any((job.get('keep') or {}).get(k) for k in KEEP)


def keep_words(tool: str, keep: dict) -> list[str]:
    """The keep flags of a retention. restic and Borg get only the rules that keep something; Kopia's policy gets every rule, since a
    rule it is not given falls back to its own default."""
    flags = KEEP_FLAGS[tool]
    if tool == 'kopia':
        if not any(keep.get(k) for k in KEEP):
            return [f'{flags[k]}={KOPIA_KEEP_ALL if k == "last" else 0}' for k in KEEP]
        return [f'{flags[k]}={int(keep.get(k) or 0)}' for k in KEEP]
    return [f'{flags[k]}={int(keep[k])}' for k in KEEP if keep.get(k)]


def check_words(tool: str, percent: int) -> list[str]:
    if tool == 'restic':
        return ['--read-data'] if percent >= 100 else [f'--read-data-subset={percent}%'] if percent else []
    if tool == 'borg':
        return ['--verify-data'] if percent else []      # Borg reads all of it or none
    return [f'--verify-files-percent={percent}'] if percent else []


def retention_sentence(job: dict) -> str:
    """The step check's line: retention is deleting."""
    keep = job.get('keep') or {}
    if keeps_all(job):
        return 'keeps every snapshot: the repository only grows'
    names_ = {'last': 'last', 'hourly': 'hourly', 'daily': 'daily', 'weekly': 'weekly', 'monthly': 'monthly', 'yearly': 'yearly'}
    kept = [f'{keep[k]} {names_[k]}' for k in KEEP if keep.get(k)]
    text = ', '.join(kept[:-1]) + (' and ' if len(kept) > 1 else '') + kept[-1]
    line = f'deletes snapshots of {job["src"]} older than the {text} it keeps, at each run: retention is deleting'
    if job.get('prune') == 'with-retention':
        line += ', and gives their space back'
    return line


# ── the words of each command ───────────────────────────────────────
def paths(job: dict, etc: str = ETC, var: str = VAR, cache: str = CACHE) -> dict:
    """Where a job's files are on its runner. The secret ones are root-only, written by the deploy."""
    jid = job['id']
    return {'keyfile': f'{etc}/jobs/{jid}.repokey', 'envfile': f'{etc}/jobs/{jid}.env', 'key': f'{etc}/jobs/{jid}.key',
            'hostkey': f'{etc}/jobs/{jid}.hostkey', 'gcs': f'{etc}/jobs/{jid}.gcs.json', 'rclone': f'{etc}/jobs/{jid}.rclone.conf',
            'kopia': f'{etc}/jobs/{jid}.kopia', 'state': f'{var}/jobs/{jid}', 'excludes': f'{var}/jobs/{jid}/excludes',
            'restic_cache': f'{cache}/restic/{jid}', 'borg_base': f'{var}/borg/{jid}', 'kopia_cache': f'{cache}/kopia/{jid}'}


def ssh_words(job: dict, p: dict, route: bool = True) -> list[str]:
    """ssh to the repository host with the job key and the host key StorageForge pinned. Every word is fixed or a path StorageForge made.
    route=False: the words Kopia keeps in its config file, without the route's ConnectTimeout, which its ssh program adds at each call.
    The key exchange word is the policy's for the repository host (REPO_KEX) as an OpenSSH with every algorithm works it out; storageforge-job
    works it out on the host (kex_for). Kopia keeps none: its ssh program adds it at each call."""
    from .pqpolicy import word
    return (['ssh'] + ([word(job.get('repo_kex') or 'strict')] if route else []) + ['-o', 'BatchMode=yes'] + (['-o', 'ConnectTimeout=15'] if route else []) + ['-o', 'IdentitiesOnly=yes', '-i', p['key'], '-p', str(job.get('repo_port') or 22),
            '-o', 'HostKeyAlias=storageforge-repo', '-o', f'UserKnownHostsFile={p["hostkey"]}', '-o', 'StrictHostKeyChecking=yes'])


def repository(job: dict) -> str:
    """The REPO a job's conf holds: restic's repository word, Borg's repository, Kopia's folder (its other kinds use KOPIA_STORAGE)."""
    tool, kind = job['tool'], job['kind']
    if kind == 'local':
        return job['repo']
    if kind == 'backend':
        return restic_repository(job['backend'], job['where']) if tool == 'restic' else job['where']
    if tool == 'restic':
        return f'rclone:storageforge:{job["id"]}'         # the repository host's forced command serves one folder whatever this says
    if tool == 'borg':
        host = job['repo_host']
        return f'ssh://{DEPLOY_USER}@{host}:{job["repo_port"] or 22}{job["repo"]}'
    return job['repo']


def kopia_storage_words(job: dict, p: dict) -> list[str]:
    kind = job['kind']
    if kind == 'local':
        return ['filesystem', f'--path={job["repo"]}']
    if kind == 'host':     # the forced command's rclone serve sftp has the repository folder as its root, so the path is / (the lab confirms)
        return ['sftp', '--path=/', f'--host={job["repo_host"].strip("[]")}', f'--port={job["repo_port"] or 22}', f'--username={DEPLOY_USER}',
                '--external', f'--ssh-command={p["kopia"]}/ssh', '--ssh-args=' + ' '.join(ssh_words(job, p, route=False)[1:])]
    files = {'GOOGLE_APPLICATION_CREDENTIALS': p['gcs']} if any(c['env'] == 'GOOGLE_APPLICATION_CREDENTIALS' for c in job['credentials']) else {}
    return kopia_storage(job['backend'], job['where'], files)


def _cmd(tool: str, env: dict, argv: list[str], cwd: str | None = None, password_from: str | None = None) -> dict:
    return {'tool': tool, 'env': env, 'argv': [tool] + argv, 'cwd': cwd, 'password_from': password_from}


def env_of(job: dict, p: dict) -> dict:
    """The plain environment of the tool: where the repository, the key file and the caches are. Never a value from the vault."""
    tool = job['tool']
    files = {}
    if job['kind'] == 'backend':
        envs = {c['env'] for c in job['credentials']}
        if 'GOOGLE_APPLICATION_CREDENTIALS' in envs:
            files['GOOGLE_APPLICATION_CREDENTIALS'] = p['gcs']
        if 'RCLONE_CONFIG_SECRET' in envs:
            files['RCLONE_CONFIG'] = p['rclone']
    if tool == 'restic':
        return {'RESTIC_REPOSITORY': repository(job), 'RESTIC_PASSWORD_FILE': p['keyfile'], 'RESTIC_CACHE_DIR': p['restic_cache'], **files}
    if tool == 'borg':
        env = {'BORG_REPO': repository(job), 'BORG_PASSCOMMAND': f'cat {p["keyfile"]}', 'BORG_BASE_DIR': p['borg_base'],
               'BORG_RELOCATED_REPO_ACCESS_IS_OK': 'no', 'BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK': 'no'}
        if job['kind'] == 'host':
            env['BORG_RSH'] = ' '.join(ssh_words(job, p))
        return env
    return {'KOPIA_CHECK_FOR_UPDATES': 'false', **files}


VERBS = ('exists', 'create', 'backup', 'dryrun', 'forget', 'forget-dry', 'prune', 'check', 'snapshots', 'ls', 'restore', 'policy')


def words(job: dict, verb: str, *, snapshot: str | None = None, rel: str = '', target: str | None = None, bw: int | None = None,
          etc: str = ETC, var: str = VAR, cache: str = CACHE) -> list[dict]:
    """The commands one verb runs for this job, in order: each {'tool', 'env', 'argv', 'cwd', 'password_from'}. password_from is the
    key file whose content storageforge-job puts into KOPIA_PASSWORD; it is never a word. An empty list: nothing to run (retention
    that keeps everything, a policy for a tool that has none)."""
    if verb not in VERBS:
        raise ValueError(f'no verb {verb}')
    tool, jid, src, host = job['tool'], job['id'], job['src'], job['host']
    of = job.get('of') or jid                                       # whose snapshots: another job's for a retention job (BK-08)
    p = paths(job, etc, var, cache)
    env = env_of(job, p)
    if verb in ('ls', 'restore'):
        if not SNAPSHOT_ID[tool].fullmatch(snapshot or ''):
            raise ValueError(f'bad {tool} snapshot id')
        if '..' in rel.split('/') or rel.startswith('/') or '\n' in rel or '\0' in rel:
            raise ValueError('bad path')
        rel = rel.strip('/')
    if verb == 'restore':
        if not rel:
            raise ValueError('pick a file or folder to restore')
        target = _path(target, 'the restore target')
    inside = src.rstrip('/') + '/' + rel if rel else src           # the folder or file in the snapshot, as the source had it
    if tool == 'restic':
        o = []
        if job['kind'] == 'host':      # restic starts ssh as its rclone; the host's forced command serves one folder (the lab confirms)
            o = ['-o', 'rclone.program=ssh', '-o', 'rclone.args=' + ' '.join(ssh_words(job, p)[1:]) + f' {DEPLOY_USER}@{job["repo_host"].strip("[]")}']
        c = lambda *a: [_cmd('restic', env, o + list(a))]           # noqa: E731
        sel = [f'--tag=sf-job:{of}', f'--host={host}']
        if verb == 'exists':
            return c('cat', 'config')
        if verb == 'create':
            return c('init')
        if verb in ('backup', 'dryrun'):
            a = ['backup', '--json'] + sel + (['--dry-run'] if verb == 'dryrun' else []) + (['--one-file-system'] if job['one_fs'] else [])
            a += ([f'--exclude-file={p["excludes"]}'] if job['excludes'] else []) + ([f'--compression={job["compression"]}'] if job['compression'] else [])
            a += [f'--limit-upload={int(bw)}'] if bw else []
            return c(*a, src)
        if verb in ('forget', 'forget-dry'):
            if keeps_all(job):
                return []
            dry = verb == 'forget-dry'
            return c('forget', '--json', *sel, '--group-by=host,tags', *(['--dry-run'] if dry else []), *keep_words(tool, job['keep']),
                     *(['--prune'] if job['prune'] == 'with-retention' and not dry else []))
        if verb == 'prune':
            return c('prune')
        if verb == 'check':
            return c('check', *check_words(tool, job['check_data']))
        if verb == 'snapshots':
            return c('snapshots', '--json', *sel)
        if verb == 'ls':
            return c('ls', '--json', snapshot, inside)
        if verb == 'restore':
            return c('restore', snapshot, f'--target={target}', f'--include={inside}')
        return []
    if tool == 'borg':
        c = lambda *a, cwd=None: [_cmd('borg', env, list(a), cwd)]  # noqa: E731
        wait = '--lock-wait=600'
        glob = f'--glob-archives=sf-{of}.*'
        base = inside.lstrip('/')                                   # Borg keeps paths without their leading slash; pp: so none reads as an option
        if verb == 'exists':
            return c('info')
        if verb == 'create':
            return c('init', '--encryption=repokey-blake2', '--make-parent-dirs')
        if verb in ('backup', 'dryrun'):
            a = ['create'] + (['--dry-run', '--list'] if verb == 'dryrun' else ['--json']) + [wait] + (['--one-file-system'] if job['one_fs'] else [])
            a += ([f'--exclude-from={p["excludes"]}'] if job['excludes'] else []) + ([f'--compression={job["compression"]}'] if job['compression'] else [])
            a += [f'--upload-ratelimit={int(bw)}'] if bw else []
            return c(*a, f'::sf-{jid}.{{now:{ARCHIVE_TIME}}}', src)
        if verb in ('forget', 'forget-dry'):
            if keeps_all(job):
                return []
            dry = verb == 'forget-dry'
            out = c('prune', wait, '--list', glob, *(['--dry-run'] if dry else []), *keep_words(tool, job['keep']))
            if not dry and job['prune'] == 'with-retention':
                out += c('compact', wait)
            return out
        if verb == 'prune':
            return c('compact', wait)
        if verb == 'check':
            return c('check', wait, *check_words(tool, job['check_data']))
        if verb == 'snapshots':
            return c('list', '--json', glob) + c('info', '--json', glob, '--last', '50')
        if verb == 'ls':
            return c('list', '--format={type}{TAB}{size}{TAB}{isomtime}{TAB}{path}{NUL}', f'::{snapshot}', *([f'pp:{base}'] if base else []))
        if verb == 'restore':
            return c('extract', f'::{snapshot}', f'pp:{base}', cwd=target)
        return []
    # Kopia: its own config file per job, connected without keeping a password file; the password from the key file into its environment
    g = [f'--config-file={p["kopia"]}/repository.config', f'--log-dir={p["kopia_cache"]}/logs']
    c = lambda *a: [_cmd('kopia', env, g + list(a), None, p['keyfile'])]   # noqa: E731
    who = [f'--override-username=sf-{jid}', f'--override-hostname={host}', f'--cache-directory={p["kopia_cache"]}', '--no-persist-credentials']
    storage = kopia_storage_words(job, p)
    if verb == 'exists':
        return c('repository', 'connect', *storage, *who)
    if verb == 'create':
        return c('repository', 'create', *storage, *who) + c('maintenance', 'set', '--owner=me')
    if verb == 'policy':
        a = ['policy', 'set', src, *keep_words(tool, job['keep'])] + ([f'--compression={job["compression"]}'] if job['compression'] else [])
        a += [f'--one-file-system={"true" if job["one_fs"] else "false"}', '--clear-ignore'] + [f'--add-ignore={x}' for x in job['excludes']]
        return c(*a)
    if verb == 'backup':
        return c('snapshot', 'create', src, '--json')
    if verb == 'dryrun':
        return c('snapshot', 'estimate', src)
    if verb in ('forget', 'forget-dry'):
        return c('snapshot', 'expire', src, *(['--delete'] if verb == 'forget' else []))   # without --delete it only lists: the lab confirms
    if verb == 'prune':
        return c('maintenance', 'run', '--full')
    if verb == 'check':
        return c('snapshot', 'verify', *check_words(tool, job['check_data']), f'--sources=sf-{jid}@{host}:{src}')
    if verb == 'snapshots':
        return c('snapshot', 'list', src, '--json')
    if verb == 'ls':
        return c('ls', '-l', snapshot + (f'/{rel}' if rel else ''))
    if verb == 'restore':
        return c('snapshot', 'restore', f'{snapshot}/{rel}', target)
    return []


def shell(cmd: dict) -> str:
    """One command as a line of shell, for a dry run's report or a person reading it: every word quoted, the password never there."""
    env = ' '.join(f'{k}={shlex.quote(v)}' for k, v in cmd['env'].items())
    pw = 'KOPIA_PASSWORD=<from ' + shlex.quote(cmd['password_from']) + '> ' if cmd.get('password_from') else ''
    line = (env + ' ' if env else '') + pw + shlex.join(cmd['argv'])
    return f'(cd {shlex.quote(cmd["cwd"])} && {line})' if cmd.get('cwd') else line


def conf_lines(job: dict) -> str:
    """The backup keys of a job's conf (/etc/storageforge/jobs/ID.conf), as storageforge-job's bk_* functions read them. Names of
    vault secrets and plain settings only; each value one quoted word."""
    q = shlex.quote
    keep = job['keep']
    v = {'TOOL': job['tool'], 'REPO_KIND': job['kind'], 'REPO': repository(job), 'REPO_HOST': (job.get('repo_host') or '').strip('[]'),
         'REPO_PORT': str(job.get('repo_port') or 22), 'BACKEND': job.get('backend') or '', 'BK_HOST': job['host'],
         **{f'KEEP_{k.upper()}': str(keep[k]) for k in KEEP}, 'PRUNE': job['prune'], 'CHECK': job['check'],
         'CHECK_DATA': str(job['check_data']), 'COMPRESSION': job['compression'] or '', 'KEY_MODE': job['key_mode'],
         'KEY_NAME': job['key_secret'] or '', 'APPEND_ONLY': '1' if job['append_only'] else '0', 'ONE_FS': '1' if job['one_fs'] else '0',
         **({'RETAIN_OF': job['of']} if job.get('of') and job['of'] != job['id'] else {}),
         **({'KEY_FILE': job['key_file']} if job.get('key_file') else {})}
    storage = kopia_storage_words(job, paths(job)) if job['tool'] == 'kopia' and job['kind'] != 'host' else []
    run = ''
    if job['key_mode'] == 'run':      # which vault secret each credential is, so a run finds its value in what comes on stdin
        run = 'RUN_CREDS=(' + ' '.join(q(f'{c["env"]}={c["secret"]}') for c in job['credentials']) + ')\n'
        if any(c['env'] == 'RCLONE_CONFIG_SECRET' for c in job['credentials']):
            run += f'RUN_RCLONE_REMOTE={q(job["where"].split(":", 1)[0])}\n'
    return (''.join(f'{k}={q(val)}\n' for k, val in v.items())
            + 'KOPIA_STORAGE=(' + ' '.join(q(x) for x in storage) + ')\n' + run)


# ── what the tools print ────────────────────────────────────────────
_TIME = re.compile(r'(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.(\d+))?\s*(Z|[+-]\d\d:?\d\d)?')


def _epoch(text) -> int | None:
    """Seconds since 1970 of an ISO time a tool printed; one without a zone is taken as UTC (Borg prints the host's local time: the lab
    confirms how far that is off)."""
    m = _TIME.search(text) if isinstance(text, str) else None
    if not m:
        return None
    try:
        tz = dt.timezone.utc
        if m[8] and m[8] != 'Z':
            z = m[8].replace(':', '')
            tz = dt.timezone((1 if z[0] == '+' else -1) * dt.timedelta(hours=int(z[1:3]), minutes=int(z[3:5])))
        return int(dt.datetime(*(int(m[i]) for i in range(1, 7)), tzinfo=tz).timestamp())
    except (ValueError, OverflowError):
        return None


def _json(text):
    try:
        return hostdoc.load_json(text)
    except (hostdoc.Refused, ValueError, TypeError, RecursionError):
        return None


def _json_docs(text: str) -> list:
    """One or more JSON documents concatenated in text, each loaded through hostdoc.load_json."""
    if not isinstance(text, str):
        return []
    s = text.strip()
    if not s:
        return []
    one = _json(s)
    if one is not None:
        return [one]
    dec = json.JSONDecoder()
    docs, i, n = [], 0, len(s)
    while i < n:
        while i < n and s[i].isspace():
            i += 1
        if i >= n:
            break
        try:
            _, end = dec.raw_decode(s, i)
        except (ValueError, RecursionError):
            break
        doc = _json(s[i:end])
        if doc is not None:
            docs.append(doc)
        i = end
    return docs


def _int(v) -> int | None:
    return digits.number(v, digits.SIZE)


def _json_lines(text: str):
    for line in text.splitlines() if isinstance(text, str) else ():
        line = line.strip()
        if line.startswith('{'):
            d = _json(line)
            if isinstance(d, dict):
                yield d


def parse_snapshots(tool: str, text: str, src: str | None = None) -> list[dict]:
    """A job's snapshots from what 'restic snapshots --json', 'borg list --json' / 'borg info --json' or 'kopia snapshot list --json'
    printed: each {'id', 'time', 'size', 'paths'}, newest first. What cannot be read is left out. Kopia's id is the root object (k...),
    which browse and restore take."""
    out = []
    if tool == 'borg':
        paths = [src] if isinstance(src, str) and src else []
        by_id: dict[str, dict] = {}
        for d in _json_docs(text):
            if not isinstance(d, dict) or not isinstance(d.get('archives'), list):
                continue
            for a in d['archives']:
                if not isinstance(a, dict):
                    continue
                name = a.get('archive') or a.get('name')
                if not isinstance(name, str) or not SNAPSHOT_ID['borg'].fullmatch(name):
                    continue
                stats = a.get('stats') if isinstance(a.get('stats'), dict) else {}
                size = digits.number(stats.get('original_size'), digits.SIZE)
                t = _epoch(a.get('time') or a.get('start'))
                if name in by_id:
                    if size is not None:
                        by_id[name]['size'] = size
                    if by_id[name]['time'] is None and t is not None:
                        by_id[name]['time'] = t
                else:
                    by_id[name] = {'id': name, 'time': t, 'size': size, 'paths': list(paths)}
        out = list(by_id.values())
        return sorted(out, key=lambda s: -(s['time'] or 0))
    data = _json(text.strip()) if isinstance(text, str) else None
    if tool == 'restic' and isinstance(data, list):
        for s in data:
            if not isinstance(s, dict) or not isinstance(s.get('id'), str) or not SNAPSHOT_ID['restic'].fullmatch(s['id']):
                continue
            summ = s.get('summary') if isinstance(s.get('summary'), dict) else {}
            out.append({'id': s['id'], 'time': _epoch(s.get('time')), 'size': _int(summ.get('total_bytes_processed')),
                        'paths': [x for x in s.get('paths') or [] if isinstance(x, str)] if isinstance(s.get('paths'), list) else []})
    elif tool == 'kopia' and isinstance(data, list):
        for s in data:
            if not isinstance(s, dict):
                continue
            root = s.get('rootEntry') if isinstance(s.get('rootEntry'), dict) else {}
            obj = root.get('obj')
            if not isinstance(obj, str) or not SNAPSHOT_ID['kopia'].fullmatch(obj):
                continue
            src = s.get('source') if isinstance(s.get('source'), dict) else {}
            summ = root.get('summ') if isinstance(root.get('summ'), dict) else {}
            stats = s.get('stats') if isinstance(s.get('stats'), dict) else {}
            out.append({'id': obj, 'time': _epoch(s.get('startTime')), 'size': _int(summ.get('size')) if summ else _int(stats.get('totalSize')),
                        'paths': [src['path']] if isinstance(src.get('path'), str) else []})
    return sorted(out, key=lambda s: -(s['time'] or 0))


_KOPIA_LS = re.compile(r'^([-dlLcbps?])\S{9,}\s+(\d+)\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:\.\d+)?\s+(\S+)\s+(\S+)\s+(.+)$')


def parse_listing(tool: str, text: str, folder: str = '') -> list[dict]:
    """One folder of a snapshot, from what storageforge-job printed for a browse: restic's 'ls --json' lines (only the direct children
    of folder are kept, the folder as the source had it), Borg's lines (already cut to the children on the host: type, size, time,
    name, tab-separated) or Kopia's 'ls -l'. Each entry {'type': d|f|l, 'size', 'mtime', 'name'}, the shape snapjobs.parse_entries
    gives, at most LIST_MAX, by name."""
    out = []
    if not isinstance(text, str):
        return out
    if tool == 'restic':
        base = '/' + folder.strip('/') if folder.strip('/') else '/'
        for d in _json_lines(text):
            if d.get('struct_type', 'node') != 'node' or not isinstance(d.get('path'), str) or not isinstance(d.get('name'), str):
                continue
            if posixpath.dirname(d['path'].rstrip('/')) != base or not d['name'] or '/' in d['name']:
                continue
            t = {'dir': 'd', 'file': 'f', 'symlink': 'l'}.get(d.get('type'))
            if t:
                out.append({'type': t, 'size': _int(d.get('size')) or 0, 'mtime': _epoch(d.get('mtime')) or 0, 'name': d['name']})
    elif tool == 'borg':
        for line in text.splitlines():
            parts = line.split('\t')
            if len(parts) != 4 or parts[0] not in ('d', 'f', 'l') or not parts[3] or '/' in parts[3]:
                continue
            try:
                size = int(parts[1] or 0)
            except ValueError:
                continue
            out.append({'type': parts[0], 'size': max(size, 0), 'mtime': _epoch(parts[2]) or 0, 'name': parts[3]})
    elif tool == 'kopia':
        for line in text.splitlines():
            m = _KOPIA_LS.match(line)
            if not m:
                continue
            t = {'-': 'f', 'd': 'd', 'l': 'l', 'L': 'l'}.get(m[1])
            name = m[6].rstrip('/') if t == 'd' else m[6]
            if not t or not name or '/' in name:
                continue
            out.append({'type': t, 'size': int(m[2]), 'mtime': _epoch(m[3]) or 0, 'name': name})
    return sorted(out, key=lambda e: e['name'])[:LIST_MAX]


def parse_summary(tool: str, text: str) -> dict:
    """What one backup run did, from the tool's JSON: {'snapshot', 'bytes' (added to the repository), 'files' (read)}, with None for
    what it did not say. Kopia does not say what a snapshot added, so its bytes stay None."""
    out = {'snapshot': None, 'bytes': None, 'files': None}
    if not isinstance(text, str):
        return out
    if tool == 'restic':
        for d in _json_lines(text):
            if d.get('message_type') == 'summary':
                out = {'snapshot': d.get('snapshot_id') if isinstance(d.get('snapshot_id'), str) else None,
                       'bytes': _int(d.get('data_added')), 'files': _int(d.get('total_files_processed'))}
    elif tool in ('borg', 'kopia'):
        start = text.find('{')
        d = _json(text[start:].strip()) if start >= 0 else None
        if tool == 'borg' and isinstance(d, dict) and isinstance(d.get('archive'), dict):
            a = d['archive']
            stats = a.get('stats') if isinstance(a.get('stats'), dict) else {}
            out = {'snapshot': a.get('name') if isinstance(a.get('name'), str) else None,
                   'bytes': _int(stats.get('deduplicated_size')), 'files': _int(stats.get('nfiles'))}
        elif tool == 'kopia' and isinstance(d, dict):
            root = d.get('rootEntry') if isinstance(d.get('rootEntry'), dict) else {}
            stats = d.get('stats') if isinstance(d.get('stats'), dict) else {}
            files = _int(stats.get('fileCount'))
            out = {'snapshot': root.get('obj') if isinstance(root.get('obj'), str) else None, 'bytes': None, 'files': files}
    return out


_BORG_PRUNE = re.compile(r'^\s*(Would prune|Pruning archive)[^:]*:\s+(\S+)\s+(.*)$')
_KOPIA_EXPIRE = re.compile(r'\b(k?[0-9a-f]{16,64})\b')


def parse_retention(tool: str, text: str) -> list[dict]:
    """The snapshots a retention would delete (a dry run) or deleted, from restic's 'forget --json', Borg's 'prune --list' or Kopia's
    'snapshot expire': each {'id', 'time'}. Kopia's lines are read loosely, an id and a time on one line: the lab confirms the format."""
    out = []
    if not isinstance(text, str):
        return out
    if tool == 'restic':
        start = text.find('[')
        data = _json(text[start:].strip()) if start >= 0 else None
        for group in data if isinstance(data, list) else ():
            for s in (group.get('remove') or []) if isinstance(group, dict) and isinstance(group.get('remove'), list) else ():
                if isinstance(s, dict) and isinstance(s.get('id'), str) and SNAPSHOT_ID['restic'].fullmatch(s['id']):
                    out.append({'id': s['id'], 'time': _epoch(s.get('time'))})
    elif tool == 'borg':
        for line in text.splitlines():
            m = _BORG_PRUNE.match(line)
            if m and SNAPSHOT_ID['borg'].fullmatch(m[2]):
                out.append({'id': m[2], 'time': _epoch(m[3])})
    elif tool == 'kopia':
        for line in text.splitlines():
            m, when = _KOPIA_EXPIRE.search(line), _epoch(line)
            if m and when is not None:
                out.append({'id': m[1], 'time': when})
    return out


# ── the Bash of storageforge-job: one function per tool and verb, built from the tables above ──
def _bash_case(pairs) -> str:
    return '|'.join(pairs)


def _keep_case() -> str:
    lines = []
    for tool in TOOLS:
        for k in KEEP:
            lines.append(f'    {tool}:{k.upper()}) echo {KEEP_FLAGS[tool][k]} ;;')
    return '\n'.join(lines)


def _check_case() -> str:
    return '\n'.join(['    restic) if ((CHECK_DATA >= 100)); then BK_WORDS=(--read-data); elif ((CHECK_DATA)); then BK_WORDS=("--read-data-subset=$CHECK_DATA%"); fi ;;',
                      '    borg) ((CHECK_DATA)) && BK_WORDS=(--verify-data) ;;',
                      '    kopia) ((CHECK_DATA)) && BK_WORDS=("--verify-files-percent=$CHECK_DATA") ;;'])


BASH_TEMPLATE = r"""# ── backup jobs: restic, Borg and Kopia (backuptools.py builds these from its tables) ──
# The job's conf gives TOOL REPO_KIND REPO REPO_HOST REPO_PORT BACKEND BK_HOST KEEP_* PRUNE CHECK CHECK_DATA COMPRESSION ONE_FS KEY_NAME (or
# KEY_FILE, the host's own password file of a backup taken over),
# KOPIA_STORAGE=() and EXCLUDES=(), with ID and SRC, and for the host kind ROUTES=() and APPEND_ONLY; a retention job names the job whose
# snapshots it looks at in RETAIN_OF. The repository key and the credentials are read from root-only files by their
# path and reach the tool in its own environment: never as a word on a command line, never through a file that is sourced.
# A job whose key is released at each run (KEY_MODE=run, its credentials' vault names in RUN_CREDS) keeps neither: bk_key_take reads them
# from the SF-SECRETS payload StorageForge sends on stdin into variables, and the tool gets the key through a pipe or its environment.
bk_paths() { # where this job's files are. A job whose key is released at each run has them in the run's own folder in memory (BK_RUN)
  BK_CACHE=/var/cache/storageforge; ((EUID)) && BK_CACHE=$VAR/cache     # tests only: root ignores it
  BK_SECRETS=$ETC/jobs BK_STATE=$VAR/jobs/$ID BK_BW=${BK_BW:-}
  BK_KEYFILE=$BK_SECRETS/$ID.repokey BK_KOPIA=$BK_SECRETS/$ID.kopia BK_KEY_LABEL="the vault key $KEY_NAME"
  if [[ -n ${KEY_FILE:-} ]]; then      # a backup taken over: the host's own password file, where it was, which StorageForge never brings
    BK_KEYFILE=$KEY_FILE BK_KEY_LABEL="the password file $KEY_FILE"
  fi
  BK_OF=${RETAIN_OF:-$ID}     # whose snapshots: the retention job of an append-only repository looks at the job it serves
  [[ $BK_OF =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || die "bad job id: $BK_OF"
  if [[ ${KEY_MODE:-file} == run ]]; then
    BK_SECRETS=${BK_RUN:-${TMPD:-/run}/storageforge/jobs/$ID.none} BK_KEYFILE=/dev/fd/3
    BK_KOPIA=$BK_SECRETS/$ID.kopia
  fi
  return 0
}
# shellcheck disable=SC2034   # BK_KEY_WHY is read by storageforge-job's backup_ready
bk_key_take() { # KEY_MODE=run, started with --key-stdin: the SF-SECRETS payload on stdin into this process's variables, never a file.
  # The repository key goes in BK_KEY, the credentials of the env file in BK_ENVS (NAME=value), and a credential that is a file into
  # BK_RUN, a folder of this run in memory, root only, which the run's first process removes when it ends, whether it worked or not. A
  # process the run starts (BK_RUN_DIR, the same folder) reads the same payload again from its stdin (bk_payload_out). Nothing is
  # printed. Without the key, BK_KEY_WHY says why, and backup_ready refuses the run with it
  [[ ${KEY_MODE:-file} == run && -z ${BK_TAKEN:-} ]] || return 0
  BK_TAKEN=1 BK_KEY_WHY='' BK_ENVS=() BK_PAYLOAD=(); unset BK_KEY
  local line name b64 c env sec v why
  local -A got=() no=()
  if ((!${BK_STDIN:-0})) || [[ -t 0 ]]; then
    BK_KEY_WHY="the repository key $KEY_NAME of job $ID is released at each run and never kept on $(uname -n): StorageForge starts this job and brings the key on its standard input"
    return 0
  fi
  if ! IFS= read -r -t 10 line || [[ $line != "SF-SECRETS 1" ]]; then BK_KEY_WHY="what came on stdin is not a secret from StorageForge"; exec 0</dev/null; return 0; fi
  while IFS=' ' read -r -t 10 name b64; do
    [[ $name == END ]] && break
    if [[ $name == REFUSED ]]; then no[${b64%% *}]=${b64#* }; continue; fi
    [[ $name =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ && $b64 =~ ^[A-Za-z0-9+/]+=*$ ]] && got[$name]=$b64
  done
  exec 0</dev/null      # whatever else came stays unread: no pre or post command can read it
  for sec in "$KEY_NAME" ${RUN_CREDS[@]+"${RUN_CREDS[@]#*=}"}; do
    if [[ -n ${got[$sec]:-} ]]; then BK_PAYLOAD+=("$sec ${got[$sec]}")
    elif [[ -n ${no[$sec]:-} ]]; then
      if [[ $sec == "$KEY_NAME" ]]; then why="the repository key $sec"; else why="the credential $sec"; fi
      BK_KEY_WHY="StorageForge did not release $why: ${no[$sec]}"; return 0
    else BK_KEY_WHY="the vault secret $sec did not come on stdin: start the job from StorageForge"; return 0; fi
  done
  if [[ -n ${BK_RUN_DIR:-} ]]; then
    [[ $BK_RUN_DIR =~ ^${TMPD:-/run}/storageforge/jobs/${ID}[.][0-9]+$ && -d $BK_RUN_DIR ]] || die "bad run folder: $BK_RUN_DIR"
    BK_RUN=$BK_RUN_DIR
  else
    BK_RUN=${TMPD:-/run}/storageforge/jobs/$ID.$$
    rm -rf -- "$BK_RUN"
    if ! (umask 077; mkdir -p -- "${BK_RUN%/*}" && mkdir -- "$BK_RUN"); then BK_KEY_WHY="could not make $BK_RUN for this run"; BK_RUN=; return 0; fi
    trap bk_run_end EXIT
  fi
  BK_KEY=$(printf '%s\n' "${got[$KEY_NAME]}" | base64 -d) || { BK_KEY_WHY="the repository key $KEY_NAME on stdin is not base64"; unset BK_KEY; return 0; }
  for c in ${RUN_CREDS[@]+"${RUN_CREDS[@]}"}; do
    env=${c%%=*} sec=${c#*=}
    v=$(printf '%s\n' "${got[$sec]}" | base64 -d) || { BK_KEY_WHY="the credential $sec on stdin is not base64"; return 0; }
    if bk_file_ok "$env"; then
      [[ -n ${BK_RUN_DIR:-} ]] && continue       # the run's first process wrote it
      if [[ $env == RCLONE_CONFIG_SECRET ]]; then
        grep -Eq '^[[:space:]]*type[[:space:]]*=' <<<"$v" || { BK_KEY_WHY="the vault secret $sec has no type = line: an rclone remote needs its type"; return 0; }
        (umask 077; { printf '[%s]\n' "$RUN_RCLONE_REMOTE"; grep -Ev '^[[:space:]]*\[' <<<"$v" || true; } >"$BK_RUN/$ID.rclone.conf")
      else (umask 077; printf '%s\n' "$v" >"$BK_RUN/$ID.gcs.json"); fi || { BK_KEY_WHY="could not write the credential $env in $BK_RUN"; return 0; }
    elif [[ $v == *$'\n'* ]]; then BK_KEY_WHY="the credential $env ($sec) is more than one line: an environment value is one line"; return 0
    else BK_ENVS+=("$env=$v"); fi
  done
  v=
  return 0
}
bk_run_end() { # the run's folder in memory goes when the run ends: the credential files and Kopia's connection
  [[ -n ${BK_RUN:-} && -z ${BK_RUN_DIR:-} ]] && rm -rf -- "$BK_RUN"
  return 0
}
bk_payload_out() { # for a process this run starts: the secrets it took, in the form they came. printf is a builtin: no command line
  ((${#BK_PAYLOAD[@]})) || return 0
  printf 'SF-SECRETS 1\n'; printf '%s\n' "${BK_PAYLOAD[@]}"; printf 'END\n'
}
bk_cred_ok() { # name -> 0 when this job's tool and backend take that credential from its env file
  case $TOOL:$BACKEND:$1 in
    @@CREDS@@) return 0 ;;
  esac
  return 1
}
bk_file_ok() { # name -> 0 when this job's tool and backend take that credential as a file
  case $TOOL:$BACKEND:$1 in
    @@FILES@@) return 0 ;;
  esac
  return 1
}
bk_export() { # in the tool's subshell only: the job's credentials into its environment, read line by line and never sourced. A job
  # whose key is released at each run has them in BK_ENVS, from stdin
  local f=$BK_SECRETS/$ID.env line name n=0
  if [[ ${KEY_MODE:-file} == run ]]; then
    for line in ${BK_ENVS[@]+"${BK_ENVS[@]}"}; do bk_export_line "$line" $((n += 1)); done
  elif [[ -r $f ]]; then
    while IFS= read -r line || [[ -n $line ]]; do
      n=$((n + 1))
      bk_export_line "$line" "$n"
    done <"$f"
  fi
  if [[ -r $BK_SECRETS/$ID.gcs.json ]] && bk_file_ok GOOGLE_APPLICATION_CREDENTIALS; then export GOOGLE_APPLICATION_CREDENTIALS="$BK_SECRETS/$ID.gcs.json"; fi
  if [[ -r $BK_SECRETS/$ID.rclone.conf ]] && bk_file_ok RCLONE_CONFIG_SECRET; then export RCLONE_CONFIG="$BK_SECRETS/$ID.rclone.conf"; fi
  return 0
}
bk_export_line() { # NAME=value line-number: exported when the name is a credential this job's tool and backend take
  local line=$1 name
  [[ -n $line && $line != \#* ]] || return 0
  name=${line%%=*}
  if [[ $line == *=* && $name =~ ^[A-Z][A-Z0-9_]{0,63}$ ]] && bk_cred_ok "$name"; then
    export "$name=${line#*=}"
  else   # the line is not shown: it may be a value
    echo "storageforge-job: line $2 of the credentials of job $ID is not a credential $TOOL takes for ${BACKEND:-this repository}: ignored" >&2
  fi
}
bk_ssh() { # [kopia] -> BK_SSH: ssh to the repository host with the job key and the host key StorageForge pinned. A route that answered
  # gives the address to connect to (HostName) and the interface: the words that name the repository keep REPO_HOST, so it never looks
  # moved. kopia: the words Kopia keeps in its config file, none of them the route's: its ssh program (bk_kopia_ssh) adds those at each call
  local wait=15; [[ ${BK_VIA:-} == lan ]] && wait=4
  BK_SSH=(ssh)
  # the key exchange the policy allows to the repository host (REPO_KEX). Not in the words Kopia keeps: its ssh program adds it at each call
  [[ ${1:-} == kopia ]] || BK_SSH+=("$(kex_for "${REPO_KEX:-strict}" "${REPO_KEX_UNTIL:-}")")
  BK_SSH+=(-o BatchMode=yes)
  [[ ${1:-} == kopia ]] || BK_SSH+=(-o "ConnectTimeout=$wait")
  BK_SSH+=(-o IdentitiesOnly=yes -i "$ETC/jobs/$ID.key" -p "${REPO_PORT:-22}"
    -o HostKeyAlias=storageforge-repo -o "UserKnownHostsFile=$ETC/jobs/$ID.hostkey" -o StrictHostKeyChecking=yes)
  if [[ ${1:-} != kopia && -n ${BK_ADDR:-} ]]; then
    BK_SSH+=(-o "HostName=$BK_ADDR" -o ServerAliveInterval=10 -o ServerAliveCountMax=3)
    [[ -n ${BK_IFACE:-} ]] && BK_SSH+=(-o "BindInterface=$BK_IFACE")
  fi
  return 0
}
bk_route() { # the host kind with routes: the first route, in the plan's order, whose address answers with the job key and the pinned host
  # key -> BK_ADDR BK_IFACE BK_VIA, exported for the run's own backup; 8 and BK_WHY when none does. The repository host's forced command starts its server whatever is
  # asked, and with no input it ends: only ssh itself exits 255. Without routes, REPO_HOST is reached as it is
  [[ $REPO_KIND == host ]] && ((${#ROUTES[@]})) || return 0
  local r via addr iface
  if [[ -n ${BK_ADDR:-} ]]; then   # the run found it already: only an address of this job's routes
    for r in "${ROUTES[@]}"; do IFS='|' read -r via addr iface <<<"$r"; [[ $addr == "$BK_ADDR" ]] && return 0; done
    BK_ADDR='' BK_IFACE='' BK_VIA=''
  fi
  for r in "${ROUTES[@]}"; do
    IFS='|' read -r via addr iface <<<"$r"
    if [[ -n $iface && ! -e /sys/class/net/$iface ]]; then echo "route $via: no interface $iface here" >&2; continue; fi
    BK_ADDR=$addr BK_IFACE=$iface BK_VIA=$via; bk_ssh
    if "${BK_SSH[@]}" "storageforge-deploy@$REPO_HOST" reach </dev/null >/dev/null 2>&1 || (($? != 255)); then
      export BK_ADDR BK_IFACE BK_VIA; return 0
    fi
    echo "route $via ($addr) does not answer" >&2
  done
  BK_ADDR='' BK_IFACE='' BK_VIA='' BK_WHY="no route to the repository host answers: tried ${ROUTES[*]}"
  echo "storageforge-job: $BK_WHY" >&2
  return 8
}
bk_restic() { # restic words...: the job's repository, key file, cache and credentials, none of them a word
  ( bk_export
    export RESTIC_REPOSITORY="$REPO" RESTIC_PASSWORD_FILE="$BK_KEYFILE" RESTIC_CACHE_DIR="$BK_CACHE/restic/$ID"
    if [[ ${KEY_MODE:-file} == run ]]; then exec 3< <(printf '%s\n' "$BK_KEY"); fi   # released at each run: a pipe, read once
    local o=()
    if [[ $REPO_KIND == host ]]; then   # restic starts ssh as its rclone; the host's forced command serves one folder (the lab confirms)
      bk_ssh; o=(-o rclone.program=ssh -o "rclone.args=${BK_SSH[*]:1} storageforge-deploy@$REPO_HOST")
    fi
    exec restic ${o[@]+"${o[@]}"} "$@" )
}
bk_borg() { # borg words...: the passphrase through BORG_PASSCOMMAND, so it is no word either
  ( bk_export
    export BORG_REPO="$REPO" BORG_PASSCOMMAND="cat $BK_KEYFILE" BORG_BASE_DIR="$VAR/borg/$ID" \
      BORG_RELOCATED_REPO_ACCESS_IS_OK=no BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=no
    if [[ ${KEY_MODE:-file} == run ]]; then   # released at each run: Borg reads it from a pipe on a descriptor
      unset BORG_PASSCOMMAND; exec 3< <(printf '%s\n' "$BK_KEY"); export BORG_PASSPHRASE_FD=3
    fi
    if [[ $REPO_KIND == host ]]; then bk_ssh; export BORG_RSH="${BK_SSH[*]}"; fi
    exec borg "$@" )
}
bk_kopia_ssh() { # the host kind: Kopia keeps the ssh words it was given in its config file and every later call uses them, so they hold
  # none of the route's. This program, Kopia's ssh command, adds the words of the route this run chose (BK_ADDR, BK_IFACE and BK_VIA,
  # which bk_route exports) at each call, before Kopia's own, since ssh takes the first value of an option
  local f=$BK_KOPIA/ssh body
  # shellcheck disable=SC2016   # the program's own words, expanded when it runs
  body=$(printf '%s\n' '#!/bin/bash' '# Written by storageforge-job: ssh to the repository host of a Kopia job, by the route its run chose' \
    'w=("${BK_KEX:--oKexAlgorithms=refused-by-storageforge-policy}" -o ConnectTimeout=15); [[ ${BK_VIA:-} == lan ]] && w=("${w[0]}" -o ConnectTimeout=4)' \
    'if [[ -n ${BK_ADDR:-} ]]; then w+=(-o "HostName=$BK_ADDR" -o ServerAliveInterval=10 -o ServerAliveCountMax=3); [[ -n ${BK_IFACE:-} ]] && w+=(-o "BindInterface=$BK_IFACE"); fi' \
    'exec ssh "${w[@]}" "$@"')
  [[ -x $f && $(<"$f") == "$body" ]] && return 0
  mkdir -p -- "$BK_KOPIA" && chmod 0700 -- "$BK_KOPIA" && printf '%s\n' "$body" >"$f.new" && chmod 0700 -- "$f.new" && mv -f -- "$f.new" "$f"
}
bk_kopia() { # kopia words...: the job's own config file and logs. Kopia has no password file, so the key goes into its environment
  ( bk_export
    if [[ $REPO_KIND == host ]]; then bk_kopia_ssh || exit 2; BK_KEX=$(kex_for "${REPO_KEX:-strict}" "${REPO_KEX_UNTIL:-}"); export BK_KEX; fi
    export KOPIA_CHECK_FOR_UPDATES=false KOPIA_PASSWORD
    if [[ ${KEY_MODE:-file} == run ]]; then KOPIA_PASSWORD=$BK_KEY; else KOPIA_PASSWORD=$(<"$BK_KEYFILE") || exit 2; fi
    exec kopia "--config-file=$BK_KOPIA/repository.config" "--log-dir=$BK_CACHE/kopia/$ID/logs" "$@" )
}
bk_keep() { # -> BK_KEEP: the keep words of this job's tool. 1 when it keeps everything, so restic and Borg run no retention
  local k v any=0
  BK_KEEP=()
  for k in LAST HOURLY DAILY WEEKLY MONTHLY YEARLY; do v=KEEP_$k; v=${!v:-0}; [[ $v =~ ^[0-9]{1,4}$ ]] || v=0; ((v)) && any=1; done
  for k in LAST HOURLY DAILY WEEKLY MONTHLY YEARLY; do
    v=KEEP_$k; v=${!v:-0}; [[ $v =~ ^[0-9]{1,4}$ ]] || v=0
    if [[ $TOOL == kopia ]]; then
      if ((!any)); then [[ $k == LAST ]] && v=@@KOPIA_ALL@@; fi
      BK_KEEP+=("$(bk_keep_flag "$k")=$((10#$v))")
    elif ((v)); then BK_KEEP+=("$(bk_keep_flag "$k")=$((10#$v))"); fi
  done
  ((any)) || [[ $TOOL == kopia ]]
}
bk_keep_flag() {
  case $TOOL:$1 in
@@KEEP@@
  esac
}
bk_check_words() { # -> BK_WORDS: how much data the check reads
  BK_WORDS=()
  [[ $CHECK_DATA =~ ^[0-9]{1,3}$ ]] || CHECK_DATA=0
  case $TOOL in
@@CHECK@@
  esac
  return 0
}
bk_excludes() { # -> the exclude file (the rules one per line, never words), or nothing when the job has none
  ((${#EXCLUDES[@]})) || return 0
  mkdir -p -- "$BK_STATE" && chmod 0700 -- "$BK_STATE" && printf '%s\n' "${EXCLUDES[@]}" >"$BK_STATE/excludes" && echo "$BK_STATE/excludes"
}
bk_state() { # rc output absent-rc closed-rc absent-words closed-words -> absent, opens or closed; 2 when the tool's answer says neither
  if (($1 == 0)); then echo opens
  elif (($1 == $3)) || grep -Eqi -- "$5" <<<"$2"; then echo absent
  elif (($1 == $4)) || grep -Eqi -- "$6" <<<"$2"; then echo closed
  else echo "storageforge-job: cannot tell whether a $TOOL repository is there: $(head -n 2 <<<"$2" | tr '\n\t' '  ' | cut -c1-200)" >&2; return 2; fi
}
bk_snap_ok() { # snapshot id -> dies unless it has this tool's shape
  case $TOOL in
    restic) [[ $1 =~ ^@@SNAP_RESTIC@@$ ]] ;;
    borg) [[ $1 =~ ^@@SNAP_BORG@@$ ]] ;;
    kopia) [[ $1 =~ ^@@SNAP_KOPIA@@$ ]] ;;
    *) false ;;
  esac || die "bad $TOOL snapshot id"
}
bk_rel_ok() { [[ $1 != *..* && $1 != /* && $1 != *$'\n'* ]] || die "bad path"; }
bk_inside() { # rel -> the folder or file in the snapshot, as the source had it
  local r=${1#/}; r=${r%/}
  if [[ -n $r ]]; then printf '%s/%s' "${SRC%/}" "$r"; else printf '%s' "$SRC"; fi
}

# restic
bk_restic_exists() {
  local out rc=0; out=$(bk_restic cat config 2>&1 >/dev/null) || rc=$?
  bk_state "$rc" "$out" 10 12 'does not exist|unable to open config file|Is there a repository at the following location' 'wrong password|no key found'
}
bk_restic_create() { bk_restic init; }
bk_restic_backup() { # [--dry-run]
  local ex w=(--json "--tag=sf-job:$BK_OF" "--host=$BK_HOST"); ex=$(bk_excludes) || return 2
  [[ ${1:-} == --dry-run ]] && w+=(--dry-run)
  ((ONE_FS)) && w+=(--one-file-system)
  [[ -n $ex ]] && w+=("--exclude-file=$ex")
  [[ -n $COMPRESSION ]] && w+=("--compression=$COMPRESSION")
  [[ -n $BK_BW ]] && w+=("--limit-upload=$BK_BW")
  bk_restic backup "${w[@]}" "$SRC"
}
bk_restic_forget() { # [--dry-run]: only this job's snapshots, by its tag and host
  bk_keep || return 0
  local w=(--json "--tag=sf-job:$BK_OF" "--host=$BK_HOST" '--group-by=host,tags')
  if [[ ${1:-} == --dry-run ]]; then w+=(--dry-run "${BK_KEEP[@]}"); else w+=("${BK_KEEP[@]}"); [[ $PRUNE == with-retention ]] && w+=(--prune); fi
  bk_restic forget "${w[@]}"
}
bk_restic_prune() { bk_restic prune; }
bk_restic_check() { bk_check_words; bk_restic check ${BK_WORDS[@]+"${BK_WORDS[@]}"}; }
bk_restic_snapshots() { bk_restic snapshots --json "--tag=sf-job:$BK_OF" "--host=$BK_HOST"; }
bk_restic_ls() { bk_snap_ok "$1"; bk_rel_ok "${2:-}"; bk_restic ls --json "$1" "$(bk_inside "${2:-}")"; }
bk_restic_restore() { # snapshot rel target (a new folder)
  bk_snap_ok "$1"; bk_rel_ok "$2"; [[ -n $2 ]] || die "pick a file or folder"
  bk_restic restore "$1" "--target=$3" "--include=$(bk_inside "$2")"
}

# Borg
bk_borg_exists() {
  local out rc=0; out=$(bk_borg info 2>&1 >/dev/null) || rc=$?
  bk_state "$rc" "$out" -1 -1 'does not exist|is not a valid repository' 'passphrase supplied in|passcommand.*incorrect|is incorrect'
}
bk_borg_create() { bk_borg init --encryption=repokey-blake2 --make-parent-dirs; }
bk_borg_backup() { # [--dry-run]
  local ex w=(); ex=$(bk_excludes) || return 2
  if [[ ${1:-} == --dry-run ]]; then w=(--dry-run --list); else w=(--json); fi
  w+=(--lock-wait=600)
  ((ONE_FS)) && w+=(--one-file-system)
  [[ -n $ex ]] && w+=("--exclude-from=$ex")
  [[ -n $COMPRESSION ]] && w+=("--compression=$COMPRESSION")
  [[ -n $BK_BW ]] && w+=("--upload-ratelimit=$BK_BW")
  bk_borg create "${w[@]}" "::sf-$ID.{now:@@ARCHIVE_TIME@@}" "$SRC"
}
bk_borg_forget() { # [--dry-run]: only this job's archives, sf-<id>.<time>
  bk_keep || return 0
  if [[ ${1:-} == --dry-run ]]; then bk_borg prune --lock-wait=600 --list "--glob-archives=sf-$BK_OF.*" --dry-run "${BK_KEEP[@]}"; return; fi
  bk_borg prune --lock-wait=600 --list "--glob-archives=sf-$BK_OF.*" "${BK_KEEP[@]}" || return
  [[ $PRUNE == with-retention ]] || return 0
  bk_borg compact --lock-wait=600
}
bk_borg_prune() { bk_borg compact --lock-wait=600; }
bk_borg_check() { bk_check_words; bk_borg check --lock-wait=600 ${BK_WORDS[@]+"${BK_WORDS[@]}"}; }
bk_borg_snapshots() { bk_borg list --json "--glob-archives=sf-$BK_OF.*" && bk_borg info --json "--glob-archives=sf-$BK_OF.*" --last 50; }
bk_borg_ls() { # snapshot rel -> type, size, time and name of each child of that folder, at most @@LIST_MAX@@. Borg lists the whole
  # subtree, so only the direct children are kept here
  bk_snap_ok "$1"; bk_rel_ok "${2:-}"
  local base t size when p name n=0 pat=()
  base=$(bk_inside "${2:-}"); base=${base#/}; base=${base%/}
  [[ -n $base ]] && pat=("pp:$base")
  while IFS=$'\t' read -r -d '' t size when p; do
    if [[ -n $base ]]; then [[ $p == "$base"/* ]] || continue; name=${p#"$base"/}; else name=$p; fi
    [[ -n $name && $name != */* && $name != *$'\n'* && $name != *$'\t'* ]] || continue
    case $t in -) t=f ;; d|l) ;; *) continue ;; esac
    printf '%s\t%s\t%s\t%s\n' "$t" "$size" "$when" "$name"
    n=$((n + 1)); ((n < @@LIST_MAX@@)) || break
  done < <(bk_borg list '--format={type}{TAB}{size}{TAB}{isomtime}{TAB}{path}{NUL}' "::$1" ${pat[@]+"${pat[@]}"})
  return 0
}
bk_borg_restore() { # snapshot rel target (a new folder): Borg extracts into the folder it runs in
  bk_snap_ok "$1"; bk_rel_ok "$2"; [[ -n $2 ]] || die "pick a file or folder"
  local base; base=$(bk_inside "$2"); base=${base#/}
  ( cd -- "$3" && bk_borg extract "::$1" "pp:$base" )
}

# Kopia
bk_kopia_who() { BK_WHO=("--override-username=sf-$ID" "--override-hostname=$BK_HOST" "--cache-directory=$BK_CACHE/kopia/$ID" --no-persist-credentials); }
bk_kopia_storage() { # -> BK_STORAGE: where the repository is
  if [[ $REPO_KIND == host ]]; then
    bk_ssh kopia; BK_STORAGE=(sftp --path=/ "--host=$REPO_HOST" "--port=${REPO_PORT:-22}" --username=storageforge-deploy --external "--ssh-command=$BK_KOPIA/ssh" "--ssh-args=${BK_SSH[*]:1}")
  else BK_STORAGE=(${KOPIA_STORAGE[@]+"${KOPIA_STORAGE[@]}"}); fi
}
bk_kopia_exists() { # connects this job's config file to the repository when it opens
  mkdir -p -- "$BK_KOPIA" "$BK_CACHE/kopia/$ID" && chmod 0700 -- "$BK_KOPIA" "$BK_CACHE/kopia/$ID" || return 2
  bk_kopia_who; bk_kopia_storage
  local out rc=0; out=$(bk_kopia repository connect "${BK_STORAGE[@]}" "${BK_WHO[@]}" 2>&1 >/dev/null) || rc=$?
  bk_state "$rc" "$out" -1 -1 'not initialized|repository not found|does not exist' 'invalid repository password'
}
bk_kopia_create() {
  bk_kopia_who; bk_kopia_storage
  bk_kopia repository create "${BK_STORAGE[@]}" "${BK_WHO[@]}" && bk_kopia maintenance set --owner=me
}
bk_kopia_policy() { # Kopia keeps retention, compression and excludes in the repository, as the policy of the folder
  local x w=("$SRC"); bk_keep
  w+=("${BK_KEEP[@]}")
  [[ -n $COMPRESSION ]] && w+=("--compression=$COMPRESSION")
  if ((ONE_FS)); then w+=(--one-file-system=true); else w+=(--one-file-system=false); fi
  w+=(--clear-ignore)
  for x in ${EXCLUDES[@]+"${EXCLUDES[@]}"}; do w+=("--add-ignore=$x"); done
  bk_kopia policy set "${w[@]}"
}
bk_kopia_backup() { # [--dry-run]
  if [[ ${1:-} == --dry-run ]]; then bk_kopia snapshot estimate "$SRC"; else bk_kopia snapshot create "$SRC" --json; fi
}
bk_kopia_forget() { # [--dry-run]: Kopia applies the policy after each snapshot by itself; this runs it now, or lists what it would delete
  if [[ ${1:-} == --dry-run ]]; then bk_kopia snapshot expire "$SRC"; else bk_kopia snapshot expire "$SRC" --delete; fi
}
bk_kopia_prune() { bk_kopia maintenance run --full; }
bk_kopia_check() { bk_check_words; bk_kopia snapshot verify ${BK_WORDS[@]+"${BK_WORDS[@]}"} "--sources=sf-$ID@$BK_HOST:$SRC"; }
bk_kopia_snapshots() { bk_kopia snapshot list "$SRC" --json; }
bk_kopia_ls() { bk_snap_ok "$1"; bk_rel_ok "${2:-}"; local r=${2#/}; r=${r%/}; bk_kopia ls -l "$1${r:+/$r}"; }
bk_kopia_restore() { # snapshot rel target (a new folder)
  bk_snap_ok "$1"; bk_rel_ok "$2"; [[ -n $2 ]] || die "pick a file or folder"
  local r=${2#/}; r=${r%/}; bk_kopia snapshot restore "$1/$r" "$3"
}

bk_jfield() { # key text -> the first value of that key in what the tool printed as JSON: a number or a string
  grep -oE "\"$1\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|[0-9]+)" <<<"$2" | head -n 1 | sed -E 's/^"[^"]*"[[:space:]]*:[[:space:]]*"?//; s/"$//'
}
bk_summary() { # what a backup printed -> BK_SNAP BYTES FILES: the snapshot it saved, the bytes it added to the repository, the files it read
  case $TOOL in
    restic) BK_SNAP=$(bk_jfield snapshot_id "$1"); BYTES=$(bk_jfield data_added "$1"); FILES=$(bk_jfield total_files_processed "$1") ;;
    borg) BK_SNAP=$(bk_jfield name "$1"); BYTES=$(bk_jfield deduplicated_size "$1"); FILES=$(bk_jfield nfiles "$1") ;;
    kopia) BK_SNAP=$(bk_jfield obj "$1"); BYTES=; FILES=$(bk_jfield fileCount "$1") ;;
  esac
  [[ $BK_SNAP =~ ^[A-Za-z0-9:.T_-]{1,80}$ ]] || BK_SNAP=      # into the run line only in the shape a snapshot id has
  [[ $TOOL == restic ]] && BK_SNAP=${BK_SNAP:0:8}
  if [[ $TOOL == kopia ]]; then BYTES=; else [[ $BYTES =~ ^[0-9]{1,18}$ ]] || BYTES=0; fi
  [[ $FILES =~ ^[0-9]{1,18}$ ]] || FILES=0
  return 0
}
bk_removed() { # what a retention printed, on stdin -> "ID<TAB>TIME" for each snapshot it would delete or deleted (parse_retention reads the same)
  local text rest part t id when
  text=$(cat)
  case $TOOL in
    restic)   # forget --json: each group's remove list comes before its reasons; each removed snapshot has its time, then its short id
      rest=$text
      while [[ $rest == *'"remove":['* ]]; do
        rest=${rest#*'"remove":['}; part=${rest%%'"reasons":'*}
        t=
        while IFS= read -r when; do
          case $when in
            '"time":'*) t=${when#'"time":"'}; t=${t%'"'}; t=${t:0:19}; t=${t/T/ } ;;
            '"short_id":'*) id=${when#'"short_id":"'}; id=${id%'"'}; [[ $id =~ ^[0-9a-f]{8,64}$ ]] && printf '%s\t%s\n' "$id" "$t"; t= ;;
          esac
        done < <(grep -oE '"(time|short_id)":"[^"]*"' <<<"$part")
      done ;;
    borg)     # prune --list: "Would prune:" in a dry run, "Pruning archive (1/2):" for real
      while IFS= read -r part; do
        [[ $part =~ ^[[:space:]]*(Would\ prune|Pruning\ archive)[^:]*:[[:space:]]+(sf-[a-z0-9-]+\.[0-9T:-]+)[[:space:]]+(.*)$ ]] || continue
        id=${BASH_REMATCH[2]} when=${BASH_REMATCH[3]}
        [[ $when =~ ([0-9]{4}-[0-9]{2}-[0-9]{2})[\ T]([0-9]{2}:[0-9]{2}:[0-9]{2}) ]] && when="${BASH_REMATCH[1]} ${BASH_REMATCH[2]}" || when=
        printf '%s\t%s\n' "$id" "$when"
      done <<<"$text" ;;
    kopia)    # snapshot expire: an id and a time on one line (the lab confirms the format)
      while IFS= read -r part; do
        [[ $part =~ (^|[^0-9a-z])(k?[0-9a-f]{16,64})([^0-9a-z]|$) ]] || continue
        id=${BASH_REMATCH[2]}
        [[ $part =~ ([0-9]{4}-[0-9]{2}-[0-9]{2})[\ T]([0-9]{2}:[0-9]{2}:[0-9]{2}) ]] || continue
        printf '%s\t%s\n' "$id" "${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"
      done <<<"$text" ;;
  esac
  return 0
}
bk_keep_text() { # -> "7 daily, 4 weekly and 12 monthly", or "every snapshot"
  local k v out=() text=
  for k in LAST HOURLY DAILY WEEKLY MONTHLY YEARLY; do
    v=KEEP_$k; v=${!v:-0}; [[ $v =~ ^[0-9]{1,4}$ ]] || v=0
    ((10#$v)) && out+=("$((10#$v)) ${k,,}")
  done
  ((${#out[@]})) || { echo "every snapshot"; return 0; }
  for k in "${!out[@]}"; do
    if ((k == 0)); then text=${out[0]}; elif ((k == ${#out[@]} - 1)); then text+=" and ${out[$k]}"; else text+=", ${out[$k]}"; fi
  done
  echo "$text"
}

bk() { # verb args... -> this job's tool runs it
  case $TOOL in restic|borg|kopia) ;; *) die "job $ID has no backup tool" ;; esac
  local verb=${1:?verb}; shift
  case $verb in exists|create|backup|forget|prune|check|snapshots|ls|restore|policy) ;; *) die "no backup verb $verb" ;; esac
  declare -F "bk_${TOOL}_$verb" >/dev/null || { echo "$TOOL has no $verb" >&2; return 0; }
  "bk_${TOOL}_$verb" "$@"
}
bk_init() { # apply only: makes the repository when none is there, and never over one
  local st; st=$(bk exists) || return 2
  case $st in
    opens) echo "the $TOOL repository opens with $BK_KEY_LABEL" ;;
    absent) bk create >&2 && echo "made a $TOOL repository" ;;
    closed) echo "storageforge-job: a repository is there and $BK_KEY_LABEL does not open it: nothing was changed" >&2; return 3 ;;
    *) return 2 ;;
  esac
}
"""


def _ere(rx: re.Pattern) -> str:
    """A snapshot id pattern for [[ =~ ]]: the same rule, written for POSIX extended expressions."""
    return rx.pattern.replace('\\.', '[.]')


BASH = (BASH_TEMPLATE
        .replace('@@CREDS@@', _bash_case(f'{t}:{b}:{e}' for (t, b), envs in CREDENTIALS.items() for e in envs if e not in FILE_CREDENTIALS))
        .replace('@@FILES@@', _bash_case(f'{t}:{b}:{e}' for (t, b), envs in CREDENTIALS.items() for e in envs if e in FILE_CREDENTIALS))
        .replace('@@KEEP@@', _keep_case()).replace('@@CHECK@@', _check_case()).replace('@@KOPIA_ALL@@', str(KOPIA_KEEP_ALL))
        .replace('@@SNAP_RESTIC@@', _ere(SNAPSHOT_ID['restic'])).replace('@@SNAP_BORG@@', _ere(SNAPSHOT_ID['borg']))
        .replace('@@SNAP_KOPIA@@', _ere(SNAPSHOT_ID['kopia'])).replace('@@ARCHIVE_TIME@@', ARCHIVE_TIME)
        .replace('@@LIST_MAX@@', str(LIST_MAX)))
