"""HTTP API and graph UI on Flask. Who is asking is the sign-in service's answer (Authelia, in front through the reverse proxy):
identity.py believes it only from the trusted proxy, and the app keeps no passwords and no sign-in of its own. Meant to sit behind
the stack's TLS reverse proxy (docker/nginx-http.conf), which asks Authelia about every request.

GET  /healthz                       liveness + readiness (no auth)
GET  /                              graph UI; without a sign-in, the proxy sends the browser to the sign-in portal
GET  /planner                       storage planner UI; likewise
GET  /manage                        management planner UI: devices, the network language, changes with a rollback; likewise
POST /api/logout                    end this browser's session here; the answer says where the sign-in service signs out
POST /api/session/alive             a person is here (input, or "Stay signed in"): the idle sign-out starts counting again (is_use)
GET|PUT /api/settings/session  {"idle_minutes"}   minutes without use before a web session ends (5 to 480, 30 by default)
POST /api/reauth  {"method": "totp", "code"} | {"method": "webauthn", "credential"}   confirm it is you before commands run on
                                    hosts: a fresh second factor, checked by the sign-in service (good for REAUTH_WINDOW)
POST /api/reauth/webauthn           the sign-in service's security key challenge for the confirmation that follows
GET  /api/me                        the signed-in user
GET  /api/version                  this version, and the newest release in STORAGEFORGE_UPDATE_URL's repository (selfupdate.py)
GET  /api/users                      the people who have used the web UI, with their roles (accounts are the sign-in service's)
PUT|DELETE /api/users/<name>         {"disabled"}: turn a person off here, whatever the sign-in service says; DELETE forgets the row
GET /api/roles                       built-in and custom roles, the permission catalog, and which groups map to which role
POST /api/roles  {"name", "description", "permissions"}   add a custom role
PUT|DELETE /api/roles/<name>         change or remove one; built-in roles stay as they are
PUT  /api/roles/groups  {"groups": {"group": "role"}}   which sign-in groups give which role
GET  /login, POST /api/breakglass    only on the break-glass socket (breakglass.py): a one-time code from the machine's shell
GET  /search                         the search-only page, where accounts that cannot see hosts land
GET  /api/search/hosts               host names, for filtering a search
PUT  /api/backups/target  {"host", "path"}   after each nightly backup, copy it to that host over its deploy binding
GET  /api/capacity?host=             each filesystem's usage over 30 days, once, and when it fills up at that rate
GET  /api/file-changes?host=&scan=&limit=   what a scan found changed, grouped by folder (not /api/changes: those are change plans)
GET  /api/dupes?host=&min_size=&limit=   identical files from checksum scans
GET  /api/clamav?host=&closed=           ClamAV on each host and what it found; POST .../detections/<id>/quarantine|restore|ignore
GET  /api/security/posture?host=         What is known about each host's defenses, and what is not. The rest of /api/security is in docs/api-reference.md
GET  /api/hosts                     indexed hosts
GET  /api/graph[?host=]             nodes and edges
GET  /api/canvas[?host=]            Obsidian .canvas download
GET  /api/search?q=&host=&size_gt=&type=&under=&limit=
GET  /api/jobs                      recent scan jobs
GET  /api/audit[?limit=]            newest audit entries
GET  /api/audit/verify              hash-chain verification (unlocks the vault)
GET  /api/log[?host=&sources=&outcomes=&q=&since=&until=&limit=&offset=]   what has been done, from every source
GET  /api/log/output?id=             the full output of one deploy run or fetched log
GET  /api/log/export?format=csv|json|text[&output=1&...]   the same list as a file
GET  /api/hostlogs[?host=&unit=&level=&q=&since=&until=&limit=&offset=]   hosts' journal lines, as scans collected them
GET  /api/hostlogs/status[?host=]    how the last pickup from each host went
GET  /api/hostlogs/counts[?host=&since=&until=]   stored lines by level and by UTC hour
GET  /api/hostlogs/units[?host=]     the unit names stored, with a line count each, most first
GET  /api/hostlogs/monitor[?host=]   each host against its usual: rate, open log alerts, new kinds of line, silence, ingest health
GET  /api/hostlogs/netconsole       the hosts netconsole packets are taken from, and the receiver's state
GET  /api/hostlogs/export?format=csv|json|text[&...]   the same lines as a file
POST /api/scan  {"host": "…"}       queue a vault-backed scan
POST /api/scan/all                  queue a scan of every host with a scan binding
GET  /api/keys                      vault keys (public halves) and host bindings
POST /api/keys  {"name", "type"}     generate a key inside the vault
DELETE /api/keys/<name>              remove a key with no bindings (password confirmed)
DELETE /api/bindings/<id>            remove a binding (password confirmed)
POST /api/bindings  {"key", "host", "user", "port", "actions": [...]}   bind a key: scan, checksum, console (password confirmed)
PUT  /api/bindings/<id>  {"actions": [...]}   change what a binding allows (password confirmed)
POST /api/hostkey/confirm  {"host", "port", "fingerprint"}   a person compared the host key: pin it, passwords may go there
POST /api/keys/install  {"key", "host", "user", "port", "password", "bind", "checksum", "console"}
                                    ssh-copy-id the public key, then optionally bind it for scans (and checksums, the console)
GET  /api/access?host=               per host: how scans read the disks, and folders they could not open
GET  /api/access/script?host=&remove=1   the read-only scan access setup (or removal) script, to run as root
POST /api/access/grant  {"host", "password", "admin_user", "remove"}   run that script once over SSH with sudo
GET  /api/folders/duplicates?host=&min_files=&min_size=   folders that are copies by name and structure
GET  /api/filemap?host=&min_size=&folders=&system=   the Graph view: folders holding copies and the lines between them
GET  /api/copies                     folder copies on other hosts: suggested to keep in sync, kept in sync, and set aside
GET  /api/copies/sides?host=&path=&host=&path=   each folder's files, size and newest change, and which changed last
POST /api/copies/sync                {"src": {host, path}, "dst": {host, path}, "delete", "schedule"}: saves a Moves plan with one mirror step
POST /api/copies/dismiss             {"copies": [{host, path}, …], "dismissed": true}: these are not a backup of each other, do not suggest them
GET/PUT /api/files/ignore           paths and fragments left out of the file map and of broken-link flags
GET  /api/browse?host=&path=         subfolders of a path with their indexed sizes (for picking move sources)
DELETE /api/hosts/<name>[?keep_design=1]   retire a host (password confirmed; refused while anything is deployed there)
GET|PUT /api/hosts/<name>/schedule   the host's own scan interval and quiet hours ({"interval": "1d", "quiet_hours": "22-6"})
GET|POST /api/hosts/<name>/paths, PUT …/paths/order, DELETE …/paths/<id>, POST …/paths/<id>/test   the addresses a host is reached at (hostpaths.py)
GET  /api/moves                      saved move plans;  POST creates one from {"name", "steps": [...]}
GET|PUT|DELETE /api/moves/<id>       one plan
POST /api/moves/<id>/copy            save a copy of a plan
POST /api/moves/check                check a plan (saved or not) against the index: sizes, space, mounts, loops
GET  /api/moves/<id>/script          the Bash script that runs the plan (copy, verify, cutover, install)
GET  /api/folders/cold?host=&years=&min_size=   folders whose newest file is older than the cutoff
GET  /api/git?host=                  git repositories found by scans, with their copies and archive state
GET|PUT /api/git/ignore              path fragments hidden from the Git tab, for every host ("*") or one; "!x" shows x
GET  /api/shares/protocols            the share protocols beyond NFS and SMB (SFTP, S3, ...) and the wizard's fields for each
GET  /api/shares/check?host=         the shares (NFS, SMB and the driver protocols) in a host's design, checked against the index
GET  /api/shares/script?host=        the script that deploys them on the server and mounts them on clients
POST /api/shares/validate  {"host", "export", "index"|"was", "takeover"}   check one share before saving it (folder, access, mount points)
POST /api/shares  {"host", "export", "index"|"was"}   add the share to the host's design, or replace share #index or the share "was" {protocol, name, path}
DELETE /api/shares?host=&index= or &protocol=&name=&path=      remove a designed share from the host's design
GET  /api/shares/old?host=           the shares in the host's own config (not the design's): can each be removed, the lines that go, queued?
POST /api/shares/old  {"host", "shares": [{protocol, name, path, clients?}]}   queue their removal from the host's own config in its design
DELETE /api/shares/old?host=&protocol=&name=&path=    keep that share after all: its queued removal leaves the design
GET  /api/fs/browse?host=&path=&brief=  folders and files at a path from the index, with mounts, shares and planned mounts; brief=1 only folders and files
GET  /api/tasks                      saved storage tasks, block types, templates and where tasks are installed
POST /api/tasks  {"name", "host", "schedule", "blocks": [...], "on_fail": [...]}   save a new task
GET|PUT|DELETE /api/tasks/<id>       one task
POST /api/tasks/check                check a task (saved or not) against the index, block by block
POST /api/tasks/script               the Bash script of a task (saved or not)
GET  /api/changes/types              the task types of change plans, with their fields (the UI builds its forms from it)
GET  /api/changes                    saved change plans;  POST creates one from {"name", "tasks": [...]}
GET|PUT|DELETE /api/changes/<id>     one plan
POST /api/changes/check              check a plan against the index, task by task, in order
GET  /api/changes/<id>/script        the Bash script (report, --apply, --destructive)
GET  /api/changes/<id>/ansible       the same plan as an Ansible playbook
GET  /api/docker?host=               containers, compose stacks (running, stopped, stored), volumes, unused volumes
GET  /api/docker/usage?host=&path=   containers that use a folder (bind mounts and volume data)
GET  /api/deploy                     deploy access per host, deployed jobs and shares, open alerts, drift, settings
POST /api/deploy/setup-script        {"remove"?}: the deploy setup script, to run as root by hand (makes the deploy keys)
POST /api/deploy/access              {"host", "password", "admin_user"?, "remove"?}: set deploy access up (or remove it) with sudo once
POST /api/deploy/adopt               {"host"}: after running the setup script by hand, bind the key and test a signed run
POST /api/deploy/start               {"kind": jobs|shares|changes|tasks|clamav|security, "ref", "mode": report|apply, "title"?, "report_group"?, "paused"?, "destructive"?}
GET  /api/deploy/groups              recent deploys and how their hosts went
GET  /api/deploy/groups/<id>         one deploy and its runs, with their output (poll while running)
POST /api/deploy/groups/<id>/cancel  {"force"?}: nothing new starts; force also stops what is running
POST /api/deploy/groups/<id>/retry   run it again on the hosts that did not finish (every host, for jobs)
POST /api/deploy/check               {"host"}: what the host can run: a signed probe, or from its last scan if not set up
GET  /api/deploy/runs[/<id>]         deploy history, or one run's output
GET  /api/deploy/jobs/<id>           one deployed job and its run history
POST /api/deploy/jobs/<id>/<verb>    run, dryrun, verify, check (a backup job's repository), pause, resume, cutover, log, snapshots, dedupe
POST /api/deploy/jobs/<id>/browse  {"snapshot", "path"}   a folder inside an rsnapshot or backup snapshot (runs ls on the host)
POST /api/deploy/jobs/<id>/restore   {"snapshot", "path"}: copy it back to the source as <path>.restored-<time>
POST /api/deploy/jobs/<id>/retention {"keep": {level: count}}: how many an imported job keeps (a lower count deletes snapshots); an
                                     imported restic, Borg or Kopia backup's config is backed up first and put back if its tool refuses it
POST /api/deploy/jobs/<id>/forget    stop tracking an imported job; nothing changes on the host
GET  /api/deploy/snapjobs            rsnapshot and snapper jobs found on hosts, imported or not
POST /api/deploy/snapjobs/probe      {"host"}: look again as root (signed, read-only)
POST /api/deploy/snapjobs/import     {"host", "tool", "config"}: track a job found on a host, leaving it as it is
GET  /api/deploy/snapjobs/advice?host=&path=   which tool suits that folder's filesystem
POST /api/deploy/snapjobs/snapper    {"host", "path", "name"}: create a snapper config on btrfs and import it
GET  /api/deploy/backupjobs          restic, Borg and Kopia backups found on hosts, redacted on the host
POST /api/deploy/backupjobs/probe    {"host"}: look again as root (signed, read-only)
POST /api/deploy/backupjobs/import   {"host", "key"}: track a backup found on a host, leaving it as it is
POST /api/deploy/backupjobs/take-over {"job", "key_secret"|"key_file", "sources", "repository", "credentials"}: a Moves plan whose
                                     backup steps take an imported backup over on apply (its config backed up, its cron lines or timer off)
POST /api/deploy/jobs/<id>/give-back what a job took over, or what was taken over from an imported backup, runs again as its host set it up
POST /api/deploy/jobs/<id>/restore-test {"scratch", "name", "sample", "schedule"}: a change plan with a restore test of a backup job,
                                     on its host with the job's own key and settings (deployed from Changes)
GET|PUT /api/deploy/settings         report URL and alert channels;  POST /api/deploy/settings/test sends a test alert
GET  /api/remote/nodes               nodes that dial in through the tunnel, and whether each is connected
POST /api/remote/nodes  {"name", "endpoint"}   a new node and its install script (holds its private key; shown once)
POST /api/remote/nodes/<id>/adopt    scan a connected node and prove signed runs work; call again while it says scanning
DELETE /api/remote/nodes/<id>        revoke a node: cuts its tunnel now
POST /api/jobs/report                a job's run result (Authorization: Bearer <job token>; no session)
POST /api/jobs/state                 a running job's latest state event (same token)
GET  /api/hostconfigs[?host=]         saved host configurations: the newest of each host, or every version of one
GET  /api/hostconfigs/<id>            one version: what it holds, and what changed since the version before
GET  /api/hostconfigs/script?host=&id=   the reinstall script (mounts, accounts, shares, symlinks)
GET  /api/hostconfigs/bundle?host=&id=   a .tar.gz of scripts, records and config files (every host without host=)
POST /api/clone/preview, POST /api/clone {source, target, files, map, mode, accept: [risk ids]}   plans that copy a host onto another
GET  /api/vm/images                  the cloud images a vm-create step can start from
GET  /api/vm/specs;  PUT|DELETE /api/vm/specs/<name>   VM specs: built in, and your own
GET  /api/cloudinit/templates[?removed=1]   cloud-init templates: Login only first, then yours, with the saved plans that use each
GET  /api/cloudinit/templates/<name>[?version=N]   one version's body (the newest by default) and the list of versions
GET  /api/cloudinit/templates/<name>/compare?a=&b=   two versions in sentences
PUT  /api/cloudinit/templates/<name>  {"template", "note"?}   save a new version (cloudinit.edit; hosts.command for commands, files,
                                    the extra block or a user whose key has sudo)
DELETE /api/cloudinit/templates/<name>[?version=N]   remove a template (its versions stay for the plans that pin them), or delete
                                    one version no saved plan names
POST /api/cloudinit/render  {"name", "version"?} or {"template"}, "target", "values"?, "vm"?   the files a step would deliver, the
                                    qm words, the slots and the check items. Opens no vault, saves nothing
POST /api/cloudinit/from-step  {"type", "host"?, "params"}   a template body of what a filled VM step says beyond its login, for
                                    Make a template from this VM. Saves nothing
GET  /api/hostconfigs/packages?host=[&against=]   packages a host was given on purpose, or how two hosts differ
GET  /api/hostconfigs/packages/script?host=   a script that installs them on another machine (reports unless --apply)
GET  /api/backups                    backups on disk;  POST {"kind": "essentials"|"full"} makes one now
GET  /api/planner/hosts             scanned hosts and saved designs
GET  /api/planner/design?host=&source=saved|scan   a design: the saved one, or built from the latest scan
PUT  /api/planner/example  {"show"}  show or remove the built-in example host "atlas" for everyone
GET  /api/planner/activity?host=     staged changes, moves, shares, deployed jobs and drift on a host
PUT  /api/planner/design            save a storageforge/v1 blueprint (overlaid on the graph and reports)
POST /api/planner/changes           a design (saved or not) against the latest scan: the change-plan tasks it needs,
                                    what Changes can't do, and what the design leaves alone. Stages nothing
GET  /api/planner/versions?host=    saved versions of a design, newest first;  GET /api/planner/versions/<id> holds the design
POST /api/planner/versions          {"host", "blueprint", "name"?, "note"?} keep the design on screen as a version
POST /api/planner/versions/compare  {"id", "blueprint"?} a version against the design on screen (or the saved one), in words
POST /api/planner/versions/restore  {"id", "current"?} put a version back, keeping the design it replaces as an automatic version
DELETE /api/planner/versions/<id>   delete a version
"""
from __future__ import annotations

import collections
import functools
import ipaddress
import json
import math
import os
import queue
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, NamedTuple
from urllib.parse import urlencode, urlsplit

from flask import Flask, Response, abort, g, jsonify, redirect, request, send_from_directory, session
from flask.json.provider import DefaultJSONProvider
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager, current_user, login_required
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from . import (__version__, access, selfupdate, alerts, inframeasure, netdevice, netscan, errlog, remotes, blueprint, canvas, changes, clamav, deploy, engine, filemap, folders, gitrepos, graph, jobs, logbook, receiving, preflight, protection,
               folderwork, fromdesign, fsmap, hostconfig, hostkeys, hostlogs, keyinstall, moves, permissions, pkglist, reinstall, reset, retire, routes_accounts, routes_agent, routes_hostusers, routes_clamav, routes_access, routes_ring, routes_copies, routes_datacenter, routes_edge, routes_sfnetdevices, routes_mgmtgw, routes_git, routes_hostpaths, routes_logrules, routes_notifications, routes_infra, routes_lockdown, routes_network, routes_apiconn, routes_scheduler, routes_secplus, routes_secrets, routes_security, routes_sshca, routes_toolbox, routes_cloudinit, scheduler, security, shares, site, snapjobs, tasks, updates, users, routes_workloads, preupdate, routes_preupdate)
from . import backadopt, backtakeover, copies, steps_restoretest, netshares, rotate_keys, routecode, routes_enclave, routes_planner
from . import agentguard, agentingest, names
from . import pqpolicy, routes_pq
from . import branding, routes_branding
from . import authelia, breakglass, features, identity, routes_features
from . import codecatch, invites, routes_filesindex, routes_setup
from . import oldshares
from .runtimes import docker
from .capacity import parse_size, trends
from .db import Database, epoch
from .hostkeys import HostKeyNeeded
from .remote import RemoteError
from .runner import connect_address, scan_via_vault
from .scanner import Progress, ScanOptions
from . import pqtls   # noqa: E402  the TLS group the proxy saw, believed only from it
from .search import SearchQuery, dupes_totals, run_changes, run_dupes, run_search
from .vault import AuditLog, EnclaveMacKey, SecretBuffer, Vault, VaultError

STATIC = Path(__file__).with_name('static')
SECURITY_HEADERS = {
    # style-src-attr allows style="" attributes (the planner sizes bars and swatches inline); never <style> or scripts.
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self'; style-src-attr 'unsafe-inline'; "
                               "script-src 'self'; "
                               "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
    'Cross-Origin-Opener-Policy': 'same-origin', 'Cache-Control': 'no-store',
}
MAX_BODY = 4096
# all: every request · changes (default): requests that change something, rate-limit hits and server errors · off
ACCESS_LOG = os.environ.get('STORAGEFORGE_ACCESS_LOG', 'changes').lower()
SCAN_WORKERS = max(1, int(os.environ.get('STORAGEFORGE_SCAN_WORKERS', '4')))  # hosts scanned at once
BACKUP_HOUR = int(os.environ.get('STORAGEFORGE_BACKUP_HOUR', '3'))          # local hour for the nightly backup and prune
BACKUP_KEEP = int(os.environ.get('STORAGEFORGE_BACKUP_KEEP', '14'))         # essentials backups kept
BACKUP_FULL = int(os.environ.get('STORAGEFORGE_BACKUP_FULL_KEEP', '0'))     # full backups kept nightly (0: on demand only)
CONFIG_EXPORT_DIR = os.environ.get('STORAGEFORGE_CONFIG_EXPORT_DIR')         # nightly host config bundle: mount another machine's storage here
ALERT_TICK = 300                  # alerts and drift are re-evaluated this often (and right after a job reports)
SCHEDULE_TICK = 600               # the scheduler looks for due hosts this often (seconds)
MAX_BLUEPRINT = 2 << 20           # planner designs are the largest body we accept
MAX_IGNORE = 256 << 10            # ignore lists: up to 2000 paths
MAX_REPORT = 512 << 10            # a schedule's run report: the runner keeps its output under this
MAX_JOB_REPORT = 16 << 10         # a job's run line: 2000 characters of message, which JSON escaping can take to 12 KiB
MAX_LONG_TEXT = 512 << 10         # 200,000 characters saved, which JSON escaping can more than double
MAX_CONSOLE_INPUT = 96 << 10      # what a console takes at once, a paste of 64 KiB, which base64 makes 86
# the console page alone may have <style> elements: xterm.js sizes its character cells with one. Its scripts are still this site's only
CONSOLE_CSP = SECURITY_HEADERS['Content-Security-Policy'].replace("style-src 'self';", "style-src 'self' 'unsafe-inline';")
# Routes that take more than MAX_BODY, and how much. A validator that accepts more than this never gets to see it, so they go together.
BODY_LIMITS = {('PUT', '/api/planner/design'): MAX_BLUEPRINT, ('POST', '/api/planner/changes'): MAX_BLUEPRINT,
               ('POST', '/api/planner/versions'): MAX_BLUEPRINT + MAX_BODY, ('POST', '/api/planner/versions/compare'): MAX_BLUEPRINT + MAX_BODY,
               ('POST', '/api/planner/versions/restore'): MAX_BLUEPRINT + MAX_BODY,       # a design, and the few words that go with it
               ('PUT', '/api/files/ignore'): MAX_IGNORE, ('PUT', '/api/git/ignore'): MAX_IGNORE,
               ('POST', '/api/scheduler/report'): MAX_REPORT, ('POST', '/api/jobs/report'): MAX_JOB_REPORT,
               ('POST', '/api/security/report'): MAX_REPORT,       # a sentinel's path can be 4 KiB, which base64 makes 5.5
               ('POST', '/api/setup/invites'): 128 << 10,          # 200 people (invites.MAX_ROWS), each a name, an address and a role
               ('POST', '/api/setup/servers/keys'): 128 << 10, ('POST', '/api/setup/servers/connect'): 256 << 10,   # 256 servers (hostbatch.MAX_TARGETS), fingerprints and passwords
               ('POST', '/api/dsl/compile'): MAX_LONG_TEXT, ('POST', '/api/dsl/whatif'): MAX_LONG_TEXT, ('POST', '/api/dsl/stage'): MAX_LONG_TEXT,
               ('POST', '/api/map/views'): MAX_LONG_TEXT, ('POST', '/api/map/designs'): MAX_LONG_TEXT,
               ('PUT', '/api/planner/infrastructure'): MAX_LONG_TEXT, ('POST', '/api/cloudinit/render'): MAX_LONG_TEXT,
               ('POST', '/api/security/behavior/yara/rules'): MAX_LONG_TEXT, ('POST', '/api/security/behavior/falco'): MAX_LONG_TEXT}
# Signing in is the sign-in service's, with its own limits (Authelia's regulation). Here: second factors it did not take when a person
# confirms it is them, counted per person on top of Authelia's own count, and break-glass codes per client.
REAUTH_LIMIT = '5 per minute; 20 per hour'
BREAKGLASS_LIMIT = '10 per minute; 50 per hour'
INSTALL_LIMIT = '10 per minute'     # each attempt is one password try on the target
# Routes that run commands on hosts want a fresh second factor (POST /api/reauth) within this many seconds.
REAUTH_WINDOW = 300
SIGN_IN = '/authelia/'              # the sign-in portal, behind the same proxy (docker/nginx-http.conf)
SIGN_OUT = '/authelia/logout'
# The idle sign-out (users.idle_minutes): a session that no person has used for that long is ended, here and at the sign-in service.
# What counts as use is decided here, per request (is_use), and it is only two things: a page the browser opened, and POST STAY, which
# the page sends after input (mouse, keys, touch, scrolling; at most every 30 seconds, from whichever tab has it: session.js) and when
# "Stay signed in" is pressed. No other request counts, so polls and auto-refreshes, whatever their path, never keep a session open.
STAY = '/api/session/alive'


def is_use(method: str, path: str, headers) -> bool:
    """Whether a request is a person using the web UI, so their session's idle time starts again."""
    if method == 'POST' and path == STAY:
        return True
    if method == 'GET' and not path.startswith('/api/'):         # a page the browser opened (its scripts and styles are no-cors)
        mode = headers.get('Sec-Fetch-Mode')
        return mode == 'navigate' if mode else 'text/html' in (headers.get('Accept') or '')
    return False


KEY_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')


def session_secret_from_env() -> str:
    s = os.environ.get('STORAGEFORGE_SESSION_SECRET')
    path = os.environ.get('STORAGEFORGE_SESSION_SECRET_FILE')
    if not s and path:
        s = Path(path).read_text().strip()
    if s and len(s) < 32:
        raise SystemExit('STORAGEFORGE_SESSION_SECRET must be at least 32 characters (openssl rand -base64 48)')
    if not s:
        print('warning: STORAGEFORGE_SESSION_SECRET is not set; sessions end when the server restarts', file=sys.stderr)
        s = secrets.token_urlsafe(48)
    return s


QUIET_RE = re.compile(r'(\d{1,2})-(\d{1,2})')


def in_quiet_hours(quiet: str | None, hour: int) -> bool:
    """quiet is "22-6": from 22:00 up to, not including, 06:00, across midnight if it needs to."""
    m = QUIET_RE.fullmatch(quiet or '')
    if not m:
        return False
    start, end = int(m[1]), int(m[2])
    return start <= hour < end if start <= end else hour >= start or hour < end


class Deployable(NamedTuple):
    """What the deploy routes ask of one kind of deployable, each from the object load returns: its fingerprint, whether it puts raw
    commands on a host, the hosts its rsync blocks log in to, the hosts its sends reach, and whether what it deploys deletes by itself.
    None: the kind has no such thing. Building its runs stays in deploy_items_for, since every kind takes options of its own."""
    load: Callable | None = None
    digest: Callable | None = None
    holds_commands: Callable | None = None
    second_hops: Callable | None = None
    receivers: Callable | None = None
    deletes: Callable | None = None


def _by_name(c, ref):
    return str(ref or '')


DEPLOYABLES: dict[str, Deployable] = {
    'jobs': Deployable(lambda c, ref: moves.get_plan(c, int(ref)), digest=lambda c, plan: jobs.plan_hash(plan),
                       holds_commands=lambda c, plan: moves.has_raw_hooks(plan), deletes=lambda c, plan: moves.retention_deletes(plan)),
    'shares': Deployable(_by_name, digest=shares.design_hash),
    'changes': Deployable(lambda c, ref: changes.get_plan(c, int(ref)), digest=lambda c, plan: changes.plan_hash(plan),
                          receivers=changes.receivers),
    'tasks': Deployable(lambda c, ref: tasks.get_task(c, int(ref)), digest=lambda c, task: tasks.task_hash(task),
                        holds_commands=lambda c, task: tasks.has_command(task), second_hops=lambda c, task: tasks.second_hops(task),
                        receivers=tasks.receivers),
    'schedules': Deployable(lambda c, ref: scheduler.get_schedule(c, int(ref)), digest=scheduler.schedule_hash,
                            holds_commands=scheduler.holds_commands, second_hops=scheduler.second_hops, receivers=scheduler.receivers),
    updates.KIND: Deployable(),
    'clamav': Deployable(_by_name, digest=clamav.digest),
    'security': Deployable(_by_name, digest=security.digest),
    preupdate.KIND: Deployable(lambda c, ref: deploy.canonical(c, str(ref or '')), digest=preupdate.digest, deletes=preupdate.deletes),
}


def close_interrupted(db: Database, scans: bool = False) -> None:
    """The restart clean-up, every table in one place: work a restart cut off is marked failed (a deploy group interrupted),
    not left "running" forever, since the thread that would have closed it went with the process. scans: the file scans too,
    which only serve() asks for. A test's App leaves them be, as it always has."""
    now = int(time.time())
    conn = db.connect()
    try:
        conn.execute("UPDATE deploy_runs SET status = 'failed', finished_at = :t, output = output || :o "
                     "WHERE status IN ('queued', 'running')",
                     {'t': now, 'o': '\ninterrupted by restart: this run may or may not have finished on the host\n'})
        engine.close_interrupted(conn, now)
        netscan.close_interrupted(conn, now)
        conn.execute("UPDATE scan_jobs SET status = 'failed', finished_at = :t, result_json = :r "
                     "WHERE status IN ('queued', 'running')",
                     {'t': now, 'r': json.dumps({'error': 'interrupted by restart'})})
        if scans:
            stale = conn.all("SELECT scan_id FROM scans WHERE status = 'running'")
            if stale:
                conn.execute(f"UPDATE scans SET status = 'failed', finished_at = {db.ts(':now')} WHERE status = 'running'", {'now': now})
                print(f'marked {len(stale)} interrupted scan(s) as failed', file=sys.stderr)
    finally:
        conn.close()


def _repeat(body: Callable, wait: Callable, first: Callable | None = None) -> None:
    """The shape of every periodic loop here: first waited once, then body, what it raises traced and the loop kept, then wait
    (a sleep, or an event that wakes it sooner), forever."""
    if first:
        first()
    while True:
        try:
            body()
        except Exception:
            errlog.trace()
        wait()


def _waiter(event: threading.Event, timeout: float | None = None) -> Callable:
    """A wait for _repeat that an event ends early: it waits, then clears the event for the next round."""
    def wait():
        event.wait(timeout)
        event.clear()
    return wait


def audit_key_of(db: Database):
    """The audit MAC key a long-running process keeps (the web app, the MCP server), or None when the vault is locked: then its audit
    entries use plain SHA-256 chaining. Only the MAC key stays in memory; the KEK is wiped right after unlock."""
    conn = db.connect()
    try:
        with Vault(db, conn).unlock() as v:
            if isinstance(v.audit_key, EnclaveMacKey):
                return v.audit_key          # in the key enclave: there is nothing to keep here but where to ask
            key = SecretBuffer(32)
            key.buf[:32] = v.audit_key.view()
            key.length = 32
            return key
    except VaultError as exc:
        print(f'warning: vault locked ({exc}); API audit entries use plain SHA-256 chaining', file=sys.stderr)
        address = os.environ.get('STORAGEFORGE_ENCLAVE') or ''
        if address and not address.startswith('vm'):
            return EnclaveMacKey(address)          # the key enclave has the MAC key from the moment it is unlocked, by the starter or a person
        return None
    finally:
        conn.close()


class App:
    def __init__(self, db: Database, scan_interval: int | None = None, parallel: int = 4, timers: bool = False):
        """timers: the App serve() makes, which closes the file scans a restart cut off and whose periodic loops serve() starts
        (start_loops). A test's App has them off: they outlive the test, and the nightly backup read STORAGEFORGE_BACKUP_DIR two
        minutes later, from whichever test ran then."""
        self.db, self.parallel, self.scan_db = db, parallel, db.patient()
        self.progress: dict = {}          # job id → scanner.Progress, for the scans that are running now
        self.audit_key = audit_key_of(db)
        self.queue: queue.Queue[int] = queue.Queue()
        self.scan_done = threading.Event()
        self.enqueue_lock = threading.Lock()
        self.workers = [threading.Thread(target=self._work, name=f'scan-worker-{i}', daemon=True) for i in range(SCAN_WORKERS)]
        for w in self.workers:
            w.start()
        close_interrupted(db, scans=timers)
        self.alerts_wake = threading.Event()
        # serve() makes the folder analyses in a process of their own (folderwork.py); a test's App makes them here, where its mocks reach
        self.folder_worker = folderwork.Worker() if timers else None

    def _alerts(self):
        _repeat(lambda: alerts.evaluate(self.db), _waiter(self.alerts_wake, ALERT_TICK), first=_waiter(self.alerts_wake, 30))

    def _security(self):
        """Timelocks that have waited long enough, hosts due for a reading, and post-downtime job/run catch-up."""
        def startup_catchup():
            time.sleep(2)
            try:
                if jobs.catchup(self.db, startup=True):
                    self.alerts_wake.set()
            except Exception:
                errlog.trace()
            time.sleep(58)

        _repeat(self.security_pass, lambda: time.sleep(60), first=startup_catchup)

    def security_pass(self):
        """One pass of the controller's 60-second loop: each part's background work, unless its feature is turned off."""
        done = security.tick(self.db)
        done['infra'] = inframeasure.tick(self.db)
        from . import sfnetwork
        sfnetwork.tick_paths(self.db)       # the relay paths' hysteresis moves with time, not with who opens the page (no wake)
        # a feature turned off in Admin → Features runs nothing here until it is on again (features.py)
        if features.on_db(self.db, 'network'):
            done['devices'] = netdevice.tick(self.db)
            from . import netdash
            netdash.tick(self.db)           # the dashboard's history: one sample every five minutes (no wake)
            done['netscan'] = netscan.tick(self.db)
        from . import agentconsole, apiread, backupjobs
        if features.on_db(self.db, 'agent'):
            done['agents'] = agentguard.tick(self.db)      # wipe and stop: each agent checked from outside, over SSH
            done['agent_console'] = agentconsole.sweep(self.db)
        done['platforms'] = apiread.tick(self.db)       # platform API connections due a read, with the read-back of each token
        from . import tlspeers
        tlspeers.tick(self.db)          # what the controller's own TLS clients met, and a daily check of each endpoint (no wake)
        if features.on_db(self.db, 'backups'):
            done['backups'] = backupjobs.tick(self.db)      # backup jobs whose key is released at each run: nothing on their host starts them
        done['jobs'] = jobs.catchup(self.db, startup=False)
        if any(done.values()):
            self.alerts_wake.set()

    @staticmethod
    def canonical(conn, host: str) -> str:
        """One name per machine: a binding's IP, an ssh alias and the hostname all queue as the indexed hostname, so
        the scheduler and "Scan now" can't start two scans of one host under different names. A host just rekeyed has no
        scanned address, so its name reaches nothing yet: the IP stays as given, which is what its key binding names."""
        row = conn.all("""SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h) OR ssh_host = :h OR (ip_address = :h AND ssh_host IS NOT NULL)
                          ORDER BY CASE WHEN lower(hostname) = lower(:h) THEN 0 WHEN ssh_host = :h THEN 1 ELSE 2 END,
                                   last_scanned_at DESC""", {'h': host})   # a host's self-reported IP comes last
        return row[0][0] if row else host

    def enqueue(self, host: str, actor: str) -> int:
        conn = self.db.connect()
        try:
            host = self.canonical(conn, host)
            with self.enqueue_lock:     # workers run side by side: two requests at once must not start one host twice
                # a first scan was queued by address and gives the host its name while it runs
                busy = conn.scalar("""SELECT job_id FROM scan_jobs WHERE status IN ('queued', 'running')
                                      AND (host = :h OR host IN (SELECT ssh_host FROM hosts WHERE hostname = :h))""", {'h': host})
                if busy:
                    return busy
                jid = conn.scalar("INSERT INTO scan_jobs (host, requested_by, queued_at) VALUES (:h, :a, :t) RETURNING job_id",
                                  {'h': host, 'a': actor, 't': int(time.time())})
        finally:
            conn.close()
        self.queue.put(jid)
        return jid

    def audit(self, conn, actor: str, action: str, outcome: str, host: str | None, detail: dict):
        AuditLog(self.db, conn, self.audit_key).append(actor, action, outcome, host, None, detail)

    def _finish_job(self, jid: int, status: str, result: dict):
        """Writes a job's end on a connection of its own, so a job is never left queued or running (which would
        turn every later scan of that host away). Failing to write is logged, nothing more."""
        try:
            c = self.scan_db.connect()
            try:
                c.execute('UPDATE scan_jobs SET status = :s, finished_at = :t, result_json = :r WHERE job_id = :j',
                          {'s': status, 't': int(time.time()), 'r': json.dumps(result, default=str), 'j': jid})
            finally:
                c.close()
        except Exception:
            errlog.trace()

    def _work(self):
        while True:
            jid = self.queue.get()
            conn, finished = None, False
            try:
                conn = self.scan_db.connect()
                host, actor = conn.all('SELECT host, requested_by FROM scan_jobs WHERE job_id = :j', {'j': jid})[0]
                conn.execute("UPDATE scan_jobs SET status = 'running', started_at = :t WHERE job_id = :j",
                             {'t': int(time.time()), 'j': jid})
                try:
                    # what the last scan of this host saw is the best guess at how much this one has to read
                    expected = conn.scalar("""SELECT s.entries_seen FROM scans s JOIN hosts h ON h.host_id = s.host_id
                                              WHERE (h.hostname = :h OR h.ssh_host = :h) AND s.status IN ('ok', 'partial')
                                              ORDER BY s.scan_id DESC LIMIT 1""", {'h': host})
                    self.progress[jid] = Progress(expected or None)
                    opts = ScanOptions(parallel=self.parallel, checksum=None, progress=self.progress[jid], include_fstypes=[
                        x for x in os.environ.get('STORAGEFORGE_INCLUDE_FSTYPES', '').split(',') if x])
                    res = scan_via_vault(self.scan_db, host, opts, actor=actor,
                                         log=lambda m: errlog.say(f'[job {jid}] {m}'))
                    status, result = res['status'], res
                except Exception as exc:
                    status, result = 'failed', {'error': str(exc)}
                done = {'s': status, 't': int(time.time()), 'r': json.dumps(result, default=str), 'j': jid}
                try:
                    conn.execute('UPDATE scan_jobs SET status = :s, finished_at = :t, result_json = :r WHERE job_id = :j', done)
                except Exception:       # the connection sat idle through the whole scan and may be gone: the answer must still be written
                    errlog.trace()
                    self._finish_job(jid, status, result)
                finished = True
                self.scan_db.prune(conn)             # cheap deletes; keeps change history and denied lists bounded
            except Exception:
                errlog.trace()
                if not finished:
                    self._finish_job(jid, 'failed', {'error': 'the scan job could not be run: see the log'})
            finally:
                self.progress.pop(jid, None)
                if conn is not None:
                    conn.close()
                if self.scan_db.dialect != 'sqlite' or self.scan_db.path == ':memory:' or Path(self.scan_db.path).exists():
                    try:
                        alerts.evaluate(self.scan_db)
                    except Exception:
                        errlog.trace()
                self.scan_done.set()
                self.alerts_wake.set()

    def bound_hosts(self) -> list[str]:
        """Hosts bound by name for scanning, under their indexed hostnames."""
        return self.due_hosts(0, schedules=False)

    def due_hosts(self, interval: int | None, now: float | None = None, schedules: bool = True) -> list[str]:
        """Bound hosts whose last scan job (of any outcome) is older than the interval: the host's own if it has one, else
        the given one (None: only hosts with their own). A restart therefore never triggers a burst of scans, and a host
        that keeps failing is retried once per interval, not every tick. Quiet hours hold back the scan, not the clock."""
        now = now or time.time()
        conn = self.db.connect()
        try:
            due = []
            devices = {x for row in conn.all('SELECT name, address FROM network_devices') for x in row}       # bound for reading, and read in their own way
            for (pattern,) in conn.all("""SELECT DISTINCT host_pattern FROM key_bindings
                                          WHERE pattern_kind = 'host' AND allowed_actions LIKE :a""", {'a': '%scan%'}):
                name = self.canonical(conn, pattern)
                if pattern in devices or name in devices:
                    continue
                last = conn.scalar('SELECT max(queued_at) FROM scan_jobs WHERE host IN (:n, :p)', {'n': name, 'p': pattern})
                done = epoch(conn.scalar('SELECT last_scanned_at FROM hosts WHERE hostname = :n', {'n': name}))
                last = max(x for x in (last, done, 0) if x is not None) or None     # CLI scans count too
                every, quiet = interval, None
                if schedules:
                    own = conn.all('SELECT scan_interval, quiet_hours FROM hosts WHERE hostname = :n', {'n': name})
                    every, quiet = (own[0][0] or interval, own[0][1]) if own else (interval, None)
                if every is None or in_quiet_hours(quiet, time.localtime(now).tm_hour):
                    continue
                if name not in due and (last is None or now - last >= every * 0.95):
                    due.append(name)
            return due
        finally:
            conn.close()

    def nightly_once(self) -> dict:
        """Backups and retention. Runs at BACKUP_HOUR, and at start-up when the newest essentials backup is a day old."""
        from . import backup
        conn = self.db.connect()
        out = {}
        try:
            if backup.supported(self.db):
                try:
                    out['backup'] = backup.create(self.db, 'essentials', keep=BACKUP_KEEP)
                    if BACKUP_FULL:
                        out['full'] = backup.create(self.db, 'full', keep=BACKUP_FULL)
                    self.audit(conn, 'system', 'backup.create', 'ok', None, {k: v['path'] for k, v in out.items()})
                    out['copy'] = self.copy_off(conn, out['backup']['path'], 'system')
                except (Exception, SystemExit) as exc:
                    out['error'] = str(exc)
                    self.audit(conn, 'system', 'backup.create', 'failed', None, {'error': str(exc)[:300]})
            if CONFIG_EXPORT_DIR:
                try:
                    out['hostconfigs'] = hostconfig.export_to(conn, site.export_dir(conn, CONFIG_EXPORT_DIR))
                    self.audit(conn, 'system', 'hostconfig.export', 'ok', None, out['hostconfigs'])
                except Exception as exc:
                    out['hostconfigs_error'] = str(exc)
                    self.audit(conn, 'system', 'hostconfig.export', 'failed', None, {'error': str(exc)[:300]})
            from . import edgeconnection
            try:
                if edgeconnection.get(conn):         # the edge controller's encrypted backup, kept beside these (edge/), and its status
                    got = edgeconnection.nightly(self.db, conn)
                    out['edge'] = {k: v for k, v in got.items() if k != 'backup'} | ({'backup': got['backup']['path']} if got.get('backup') else {})
                    self.audit(conn, 'system', 'edge.backup', 'failed' if got.get('backup_error') else 'ok', None, out['edge'])
            except Exception as exc:                 # noqa: BLE001  (the edge must not stop the rest of the nightly)
                out['edge_error'] = str(exc)[:300]
            out['pruned'] = self.db.prune(conn)
        finally:
            conn.close()
        errlog.say(f'nightly: {out}')
        return out

    def copy_off(self, conn, path: str, actor: str) -> str | None:
        """Copy a backup to the host in the backup.target setting, if there is one. Returns the error, if any."""
        from . import backup
        target = alerts.get_setting(conn, 'backup.target')
        if not target:
            return None
        try:
            backup.copy_off(self.scan_db, conn, path, target, BACKUP_KEEP)
        except Exception as exc:
            self.audit(conn, actor, 'backup.copy', 'failed', target['host'], {'error': str(exc)[:300]})
            return str(exc)
        self.audit(conn, actor, 'backup.copy', 'ok', target['host'], {'path': target['path']})
        return None

    def _nightly(self):
        from . import backup

        def until_the_hour():
            now = time.localtime()
            wait = ((BACKUP_HOUR - now.tm_hour) % 24) * 3600 - now.tm_min * 60 - now.tm_sec
            time.sleep(wait if wait > 0 else wait + 86400)

        def first():
            time.sleep(120)                          # let start-up and any first scan settle
            try:
                newest = backup.listing()
                if backup.supported(self.db) and (not [b for b in newest if b['kind'] == 'essentials']
                                                  or time.time() - newest[0]['created'] > 86400):
                    self.nightly_once()
            except Exception:
                errlog.trace()
            until_the_hour()
        _repeat(self.nightly_once, until_the_hour, first)

    def _schedule(self, interval: int | None):
        def schedule_pass():
            for h in self.due_hosts(interval):
                self.enqueue(h, 'scheduler')
        _repeat(schedule_pass, lambda: time.sleep(min(interval or SCHEDULE_TICK, SCHEDULE_TICK)))


class _FromProxy(identity.NamedProxy):
    """X-Forwarded-For and -Proto, believed only from the proxy (proxy_host: its name or address). Anything else that
    reaches the app directly, on a Docker network it shares, could claim any client address. The name is looked up
    again every 30 seconds (a recreated proxy container gets a new address), and at most every 5 for an unknown peer;
    for an unknown peer whose request says who is signed in, before that request is decided (recheck).

    The lookup runs inside a request only for that recheck, bounded: getaddrinfo has no timeout of its own, and where the
    container's resolver is slow (an mDNS or search-domain timeout) every request that triggered it waited for it, 8 s at a
    time. One bounded lookup at start, then a background thread refreshes the addresses while requests read the last ones
    known; the recheck is one lookup of LOOKUP_SECS at most, at most every RECHECK_SECS."""

    def __init__(self, app, hops: int, proxy_host: str, tls_headers: bool = False, loopback_ok: bool = False):
        # Proto from the nearest proxy only: it is the one that terminated TLS
        self.plain, self.fixed = app, ProxyFix(app, x_for=hops, x_proto=1)
        self.hops = hops
        # A name that comes to resolve to loopback (an /etc/hosts line, a resolver that answers so) would make every local process
        # the proxy: without the proxy's secret, such an address is never the proxy (serve() refuses one at start, identity.check_start)
        self.loopback_ok = loopback_ok
        # X-SF-TLS-Group and -Protocol are safe only from a proxy that overwrites them, which the stack's nginx does and Caddy,
        # Traefik or a host's own nginx do not unless told to: STORAGEFORGE_PROXY_TLS_HEADERS=1 says the named proxy is such a one.
        # Only from the proxy that met the client, too (one hop). pqtls.headers_trusted is that condition, which the crypto
        # inventory asks as well, so the two never disagree
        self.tls_headers = tls_headers
        self.trusted = pqtls.headers_trusted(tls_headers, proxy_host, hops)
        self.own: frozenset[str] = frozenset()
        super().__init__(proxy_host)

    def _addresses_changed(self):
        self.own = self._own_toward(self.addrs)

    @staticmethod
    def _own_toward(addrs) -> frozenset[str]:
        """The address this process sends from to each of the proxy's: a UDP socket's connect picks the route and sends nothing."""
        own = set()
        for a in addrs:
            try:
                with socket.socket(socket.AF_INET6 if ':' in a else socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.connect((a, 9))
                    own.add(ipaddress.ip_address(s.getsockname()[0].split('%')[0]).compressed)
            except (OSError, ValueError):
                pass
        return frozenset(own)

    def _from_here(self, environ) -> bool:
        """Whether the client the proxy met is this container itself. The stack's tailscale sidecar shares this container's network,
        so a sidecar pointed at the proxy's published listener by name (proxy:8443, an .env from v0.6.11) reaches nginx from here,
        and the group nginx saw is the sidecar's own connection's, not the tailnet browser's: such a request reads relayed. The
        route through a port published on the host shows the Docker gateway instead, which this cannot tell from a LAN client: the
        sidecar's entrypoint refuses that upstream (docker/tailscale/entrypoint.sh). Only the last X-Forwarded-For entry counts,
        the one the proxy appended (hops is 1 wherever the headers are believed)."""
        last = environ.get('HTTP_X_FORWARDED_FOR', '').rsplit(',', 1)[-1].strip()
        try:
            return bool(last) and ipaddress.ip_address(last.split('%')[0]).compressed in self.own
        except ValueError:
            return False

    def _is_proxy(self, peer: str) -> bool:
        return super()._is_proxy(peer) and (self.loopback_ok or not identity.is_loopback(peer))

    def _rechecked(self, environ, peer: str) -> bool:
        """A request that says who is signed in, from an address not known to be the proxy's: the name looked up again before it is
        refused (identity.NamedProxy.recheck). Only for such a request: any other one is answered the same whoever sent it."""
        says_who = any(environ.get('HTTP_' + h.upper().replace('-', '_')) for h in identity.HEADERS)
        return says_who and self.recheck(peer) and (self.loopback_ok or not identity.is_loopback(peer))

    def __call__(self, environ, start_response):
        # /healthz uses no forwarded header and needs no lookup: compose starts the proxy only once the app is healthy, so
        # until then the name doesn't exist, and a DNS server that is slow to say so would time out the health check
        if environ.get('PATH_INFO') == '/healthz':
            return self.plain(environ, start_response)
        if not self.proxy_host:
            # X-Forwarded-For is safe from any proxy, which appends to it. The TLS headers are not: with no proxy named, whoever
            # reached the app could have set them, so the group of these requests is not known (pqtls.py)
            return self.fixed(environ, start_response)
        peer = environ.get('REMOTE_ADDR', '')
        if self._is_proxy(peer) or self._rechecked(environ, peer):
            # the TLS group and protocol the proxy set (pqtls.py): only from the named proxy, only when it is one that overwrites them,
            # and only where it is the proxy that met the client
            environ[pqtls.TRUSTED] = pqtls.RELAYED_HERE if self.trusted and self._from_here(environ) else self.trusted
            environ[identity.FROM_PROXY] = True          # and who is signed in: the proxy overwrites Remote-* from Authelia's answer
            return self.fixed(environ, start_response)
        return self.plain(environ, start_response)


class Busy(RuntimeError):
    """The server is doing as much of this kind of work as it takes at once: answered 503 with Retry-After, and the page asks again."""
    retry_after = 3

    def __init__(self, message: str, retry_after: int | None = None):
        super().__init__(message)
        if retry_after is not None:
            self.retry_after = retry_after


# Found by tests/stress/hammer.py at 32 clients: a request waiting for an analysis holds one of the server's 14 threads, so waits of 20 s left
# none for the light routes (a list of hosts took 4 s), and two builds at once only fought over one interpreter. One build at a time, and a
# short wait: then the waiting is the page's (kernel.js asks again after Retry-After), which costs the server nothing.
FOLDER_PARALLEL = 1       # folder analyses built at once
# Routes that read across the whole index, a few hundred milliseconds of the one interpreter each. At 32 clients they filled all 14 threads and
# a list of hosts (1 ms) waited 2 s behind them (tests/stress/hammer.py). At most EXPENSIVE_PARALLEL run at once, so the other threads stay
# free. One that can't start almost at once is told to come back in a second: waiting for a slot held a thread too, and with ten of them
# waiting the light routes were starved all the same.
EXPENSIVE_ROUTES = frozenset({'/api/search', '/api/dupes', '/api/hostlogs/export', '/api/log/export',
                              '/api/files-index/v1/search', '/api/files-index/v1/duplicates'})     # SF Files' search and duplicates too
EXPENSIVE_PARALLEL = 4
EXPENSIVE_WAIT = 0.25
FOLDER_WAIT = 0.25        # seconds a request waits for one before it is told to come back: at 64 clients, waits of 2 s held most threads again
FOLDER_RETRY = 2          # and when to come back
FOLDER_PENDING = 32       # builds waiting their turn: each holds a thread, so past this a new kind of request is asked back instead
FOLDER_WAIT_HERE = 30.0   # with no worker (a test's App), the analysis is made in this process and there is no page to ask again


def database_short(exc: BaseException) -> bool:
    """The database out of something for a moment, not a fault in the request: PostgreSQL's class 53 (out of memory, shared memory, disk or
    connections) and SQLite's busy lock. Found by tests/stress/hammer.py on PostgreSQL in Docker, whose 64 MiB /dev/shm ran out under parallel
    searches and each such search answered 500. Answered 503 with Retry-After instead, which the page waits out."""
    if str(getattr(exc, 'sqlstate', '') or '').startswith('53'):
        return True
    return isinstance(exc, sqlite3.OperationalError) and 'locked' in str(exc)


def remember(cache: dict, key: tuple, result, latest, keep: int = 8):
    """Into a cache keyed by (..., scan id): what an older scan left goes, then the oldest entries beyond keep. The Cleanup
    tab asks for cold and duplicate folders at once: both stay."""
    for k in [k for k in cache if k[-1] != latest]:
        del cache[k]
    while len(cache) >= keep:
        del cache[next(iter(cache))]
    cache[key] = result


def session_cookie_name(secure: bool) -> str:
    """Browsers keep cookies by host, not port: sites on one machine need their own name, or signing in to one signs
    you out of the other."""
    suffix = os.environ.get('STORAGEFORGE_COOKIE_SUFFIX', '')
    if suffix and not re.fullmatch(r'[a-z0-9-]{1,32}', suffix):
        raise SystemExit('STORAGEFORGE_COOKIE_SUFFIX: lowercase letters, digits and - only (max 32)')
    return f'{"__Host-" if secure else ""}sf_session{"_" + suffix if suffix else ""}'


class StrictJSON(DefaultJSONProvider):
    """Every answer is JSON a browser parses. json.dumps writes NaN and Infinity without a word, and JSON.parse refuses them: an answer
    that holds one (a reading an earlier release stored, a number from another machine a reader let through) has each written as null.
    The walk that does it runs only for an answer the strict dump refused, and leaves a circular reference for json to name."""

    def dumps(self, obj, **kwargs) -> str:
        kwargs['allow_nan'] = False
        try:
            return super().dumps(obj, **kwargs)
        except (ValueError, TypeError):
            return super().dumps(_finite(obj, set()), **kwargs)


def _finite(v, path: set):
    if isinstance(v, float):
        return v if math.isfinite(v) else None
    if not isinstance(v, (dict, list, tuple)) or id(v) in path:
        return v
    path.add(id(v))
    try:
        if isinstance(v, dict):
            return {'null' if isinstance(k, float) and not math.isfinite(k) else k: _finite(x, path) for k, x in v.items()}
        return [_finite(x, path) for x in v]
    finally:
        path.discard(id(v))


def create_app(core: App, session_secret: str, secure_cookies: bool = False, proxy_hops: int = 0,
               proxy_host: str = '', proxy_tls_headers: bool = False, auth_trusted: str | None = None, breakglass_mode: bool = False,
               trusted: identity.Trusted | None = None) -> Flask:
    """breakglass_mode: the copy of the web UI the break-glass socket serves (breakglass.py), where a one-time code from the machine's
    shell signs in and no identity header is believed. auth_trusted: the addresses identity headers are believed from besides the named
    proxy (STORAGEFORGE_AUTH_TRUSTED when None; nothing by default). trusted: those and the proxy's secret, as serve() read them once;
    when None, from the environment here (identity.from_env, STORAGEFORGE_AUTH_PROXY_SECRET_FILE)."""
    web = Flask(__name__, static_folder=None)
    web.json = StrictJSON(web)                # never NaN or Infinity in an answer
    web.extensions['storageforge.core'] = core
    if trusted is None:
        trusted = identity.Trusted('') if breakglass_mode else identity.from_env(proxy_host, auth_trusted)
    trusted.named = bool(proxy_hops and proxy_host)
    web.extensions['storageforge.trusted'] = trusted    # who identity headers are believed from: lockdown.request_source asks it too
    if proxy_hops:   # trust X-Forwarded-For from this many proxies, so limits and audit see the real client
        web.wsgi_app = _FromProxy(web.wsgi_app, proxy_hops, proxy_host, proxy_tls_headers, loopback_ok=trusted.secret is not None)
    # outside everything else: the proxy's secret leaves the request here, before any route, log or error page could see it
    web.wsgi_app = identity.ProxyProof(web.wsgi_app, trusted)
    web.config.update(
        SECRET_KEY=session_secret, MAX_CONTENT_LENGTH=MAX_BODY,
        # __Host-: browsers only accept it over https, for Path=/ and without Domain, so no other site or subdomain can set it
        SESSION_COOKIE_NAME=session_cookie_name(secure_cookies) + ('_bg' if breakglass_mode else ''),
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict',
        SESSION_COOKIE_SECURE=secure_cookies,
        # the cookie only carries this browser's confirmation and route key: who it is comes with every request
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    )
    db = core.db
    login = LoginManager(web)
    login.session_protection = None           # nothing to protect: the session is not what says who is signed in
    limiter = Limiter(get_remote_address, app=web, storage_uri='memory://', headers_enabled=True)

    request_db = db.lean()                    # a request reads: a small page cache, so many at once don't each hold 256 MiB

    # The break-glass sessions open now, {session id: when it ends}, kept here and not only in the cookie: signing out removes the id, so a
    # copy of the cookie taken before is worth nothing after. In memory on purpose: the break-glass copy's cookie key is new at each
    # start (breakglass_listener), so no session outlives the process anyway.
    bg_sessions: dict[str, int] = {}

    def conn():
        if 'conn' not in g:
            g.conn = request_db.connect()
        return g.conn

    expensive_slots = threading.BoundedSemaphore(EXPENSIVE_PARALLEL)

    @web.before_request
    def admit_expensive():
        if request.method == 'GET' and request.path in EXPENSIVE_ROUTES:
            if not expensive_slots.acquire(timeout=EXPENSIVE_WAIT):
                raise Busy('the server is answering as many searches and exports as it takes at once: this one is asked for again in a moment', 1)
            g.expensive = True

    @web.teardown_request
    def release_expensive(_exc):
        if g.pop('expensive', False):
            expensive_slots.release()

    @web.teardown_appcontext
    def close_conn(_exc):
        c = g.pop('conn', None)
        if c is not None:
            c.close()

    @web.before_request
    def refuse_spoofed_identity():
        """Identity headers from anywhere but the trusted proxy: refused outright, whatever the route (identity.py). The break-glass
        socket believes none at all."""
        if not identity.carries(request.headers):
            return None
        why = 'the break-glass socket believes no identity header' if breakglass_mode else identity.refusal(request.environ, trusted)
        if why:
            errlog.say(f'refused: {why}: from {identity.peer(request.environ)} {request.method} {routes_setup.log_path(request.path)}')
            return jsonify(error=f'refused: {why}'), 403
        return None

    # The names people sign in by, each with its port (authelia.sites_from_env: STORAGEFORGE_AUTH_DOMAIN, STORAGEFORGE_AUTH_DOMAINS and
    # the tailnet's STORAGEFORGE_TS_DOMAIN), read once. The proxy answers the sign-in to these and no other (its server_name), and the
    # sign-in service keeps a cookie for each; here, a person is believed signed in only on a request for one of them. Empty where no
    # name is set (a server behind a proxy of your own that names none): then the Host is the proxy's to check, as before. Names
    # that are not names (None) sign nobody in, rather than anybody by any name.
    try:
        signin_names = [] if breakglass_mode else authelia.sites_from_env()
    except authelia.AutheliaError as exc:
        errlog.say(f'the sign-in names are not valid, so nobody is signed in by any name: {exc}')
        signin_names = None

    @web.before_request
    def signin_names_only():
        """A request that says who is signed in (the proxy's identity headers, already known to be the proxy's) counts only for a Host
        that is one of the sign-in names, the name itself and nothing inside or around it; and one that changes something only from
        a page of that same name, when the browser says where it came from. What needs no sign-in (a host's report with its own
        token, the health check) is not asked: hosts post by whatever address they were given."""
        if signin_names == [] or not identity.carries(request.headers):
            return None
        site = authelia.site_of(request.host, signin_names or [])
        if site is None:
            errlog.say(f'refused: a signed-in request for {authelia.host_name(request.host)[:80]!r}, which is not a sign-in name: {request.method} {routes_setup.log_path(request.path)}')
            return jsonify(error='this address is not one people sign in by here: open the web UI by its sign-in name'), 403
        origin = request.headers.get('Origin')
        if origin and request.method not in ('GET', 'HEAD', 'OPTIONS') and authelia.origin_of(origin, signin_names or []) != site:
            return jsonify(error='this request came from another site'), 403
        return None

    @login.request_loader
    def signed_in(_req):
        """Who this request is from: the person the sign-in service vouches for (identity.py), or on the break-glass socket the
        break-glass admin while its code's time lasts. This browser's session here starts again when the person changes."""
        if breakglass_mode:
            until = bg_sessions.get(session.get('sid') or '', 0)      # this process's record, not the cookie's word: sign-out ends it
            return breakglass.user(until) if until > time.time() else None
        if request.path in authelia.ONE_FACTOR_PATHS:
            return None               # the sign-in service lets one factor through here: no sign-in to the web UI, no link spent (routes_setup.py)
        try:
            who = identity.identity(request.environ, request.headers, trusted)
            if who is None:
                return None
            user = identity.account(conn(), who)
        except identity.IdentityError as exc:
            g.refused = str(exc)
            return None
        auth = users.auth_hash(request.cookies.get(authelia.COOKIE))
        use = users.session_use(conn(), session.get('sid'), user.user_id) if session.get('who') == user.username else None
        if use and auth and use[1] and use[1] != auth:
            users.end_session(conn(), session.get('sid'))     # another sign-in at the sign-in service (its own sign-out, then in again): a new session
            use = None
        if use:
            if time.time() - use[0] > users.idle_minutes(conn()) * 60:
                idle_signout(user.username, auth, 'server')
                session.clear()
                g.idle_out = users.idle_minutes(conn())
                return None
            if is_use(request.method, request.path, request.headers):
                users.touch_session(conn(), session.get('sid'))
            return user
        if users.idled_out(conn(), user.user_id, auth):
            g.idle_out = users.idle_minutes(conn())     # the sign-in this browser still holds was signed out for being idle: sign in again
            return None
        session.clear()           # another person, or a session ended here (rotation.py): no confirmation, no route key
        session.update(who=user.username, sid=users.start_session(conn(), user.user_id, request.remote_addr, auth), login_at=int(time.time()))
        conn().execute('UPDATE users SET last_login_at = :t WHERE user_id = :u', {'t': int(time.time()), 'u': user.user_id})
        core.audit(conn(), f'web:{user.username}', 'web.login', 'ok', None,
                   {'by': 'sign-in service', 'groups': who['groups'][:20], 'role': user.role, 'tls': f'signed in over {tls_seen()["text"]}'})
        # past the sign-in service means two factors: an invite whose password was set is spent now (its page then says done)
        try:                      # bookkeeping: it never stands in the way of a sign-in
            invites.signed_in(conn(), user.username, audit=lambda a, d: core.audit(conn(), f'web:{user.username}', a, 'ok', None, d))
        except Exception:
            errlog.trace()
        return user

    def idle_signout(username: str, auth: str, by: str) -> None:
        """Ends this browser's session for being idle: here (the row is kept with the sign-in it ends, so that sign-in is refused:
        users.idled_out) and at the sign-in service, with the cookie this request carries. by: 'server' (signed_in found it idle)
        or 'page' (the page's own clock ran out first, POST /api/logout {"idle": true})."""
        minutes = users.idle_minutes(conn())
        users.end_idle(conn(), session.get('sid'), auth)
        ended = False
        cookie = request.cookies.get(authelia.COOKIE, '')
        if cookie:
            try:
                el = elevation()
                ended = el.logout(cookie, request.remote_addr or '')
                g.idle_cookies = el.set_cookies
            except Exception:             # the sign-in service out of reach: the row still refuses this sign-in (users.idled_out)
                errlog.trace()
        core.audit(conn(), f'web:{username}', 'web.idle_signout', 'ok', None,
                   {'idle_minutes': minutes, 'by': by, 'sign_in_service': 'signed out' if ended else 'not reached'})

    @login.unauthorized_handler
    def unauthorized():
        if g.get('refused'):
            return jsonify(error=g.refused), 403
        if g.get('idle_out'):
            return jsonify(error=f'signed out after {g.idle_out} minutes without use', idle=True, signout=SIGN_OUT), 401
        return jsonify(error='sign in required', signin=SIGN_IN), 401

    def fresh() -> bool:
        if breakglass.is_breakglass(current_user):
            return True                            # its code came from root's shell on the machine, minutes ago (breakglass.py)
        return session.get('who') == current_user.username and time.time() - session.get('auth_at', 0) <= REAUTH_WINDOW

    def password_stale():
        """A 403 asking the person to confirm it is them (a fresh second factor) when they last did more than REAUTH_WINDOW ago, else
        None. The name is the one every route already calls."""
        if not fresh():
            return jsonify(error='confirm it is you to run commands on hosts: a code from your authenticator app, or your security key', reauth=True), 403
        return None

    def password_confirmed(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            return password_stale() or view(*args, **kwargs)
        return wrapped

    def elevation() -> authelia.Elevation:
        where = authelia.folder()
        s = authelia.site(where)
        ca = authelia.tls_folder(where) / 'authelia.crt'
        # the sign-in service keeps one session per sign-in name: the one this browser has is the one of the name it came by
        site = authelia.site_of(request.host, signin_names or [])
        if site:
            public = authelia.public_url(*site)
        else:
            domain = os.environ.get('STORAGEFORGE_AUTH_DOMAIN') or s.get('domain') or request.host.split(':')[0]
            port = int(os.environ.get('STORAGEFORGE_HTTPS_PORT') or s.get('port') or 443)
            public = authelia.public_url(domain, port) if authelia.DOMAIN.fullmatch(domain) else f'https://{request.host}'
        return authelia.Elevation(public=public, send=web.config.get('SF_AUTHELIA_SEND'), cafile=ca if ca.exists() else None)

    def handed_on(resp, el: authelia.Elevation):
        """Authelia's new session cookie, to the browser: it gives the session a new id when it takes a second factor. This browser's
        session here follows it (users.set_session_auth), or the next request would read it as another sign-in."""
        for value in el.set_cookies:
            resp.headers.add('Set-Cookie', value)
            new = value.split(';', 1)[0].split('=', 1)[-1].strip()
            if new and not breakglass_mode:
                users.set_session_auth(conn(), session.get('sid'), users.auth_hash(new))
        return resp

    def second_factor(body: dict) -> tuple[bool | None, authelia.Elevation, str]:
        """(taken, the elevation, the method) for {"method": "totp", "code"} or {"method": "webauthn", "credential"}; taken is None
        when the body names neither."""
        el, method = elevation(), body.get('method')
        cookie = request.cookies.get(authelia.COOKIE, '')
        if method == 'totp':
            return el.totp(cookie, str(body.get('code') or ''), request.remote_addr or ''), el, method
        if method == 'webauthn':
            return el.webauthn(cookie, body.get('credential'), request.remote_addr or ''), el, method
        return None, el, ''

    def same_host_and_port(origin: str, host: str) -> bool:
        """Plain HTTP gets no Sec-Fetch-Site, so this is all that tells a page on another port apart. A Host without a port
        says nothing about it: a proxy may have dropped it."""
        try:
            o, h = urlsplit(origin), urlsplit(f'//{host}')
            port = o.port or {'http': 80, 'https': 443}.get(o.scheme)
            return o.hostname == h.hostname and (h.port is None or port == h.port)
        except ValueError:
            return False

    @web.before_request
    def same_origin_only():
        """SameSite counts another port on this host as the same site, so a page there could still post a form here with
        the cookie. Job reports send no such headers, and browsers that send neither are too old to reach this CSP."""
        if request.method in ('GET', 'HEAD', 'OPTIONS'):
            return None
        fetch, origin = request.headers.get('Sec-Fetch-Site'), request.headers.get('Origin')
        if fetch:
            ok = fetch in ('same-origin', 'none')
        else:
            ok = not origin or same_host_and_port(origin, request.host)
        return None if ok else (jsonify(error='this request came from another site'), 403)

    @web.before_request
    def role_allows():
        """Default-deny: see permissions.required."""
        if current_user.is_authenticated and not permissions.allows(current_user.permissions, request.method, request.path):
            return jsonify(error=f'your account ({current_user.role}) may not do this'), 403
        return None

    @web.before_request
    def feature_allows():
        """A feature turned off in Admin → Features (features.py): its API answers 409 and its pages 404. After role_allows, so a role
        that may not use a route still gets its 403: this only ever refuses more. Someone not signed in, and not a job with a bearer
        token, gets what the route says to them (401), not word of what is turned off."""
        if not (current_user.is_authenticated or request.headers.get('Authorization')):
            return None
        name = features.route_feature(request.path) if request.path.startswith('/api/') else features.page_feature(request.path)
        if not name or features.on(conn(), name):
            return None
        if request.path.startswith('/api/'):
            return jsonify(error=f'{name} is turned off on this server (Admin, Features)', feature=name, turned_off=True), 409
        return abort(404)

    def need(permission: str):
        """For what a route's path cannot say, such as a deploy's mode."""
        if permission not in current_user.permissions:
            abort(403, description=f'your account ({current_user.role}) may not do this')

    def may_hand_out(role: str):
        """Nobody gives out, or changes the account of, a role that can do more than they can."""
        if not users.permissions_of(conn(), role) <= current_user.permissions:
            abort(403, description=f'the role {role} can do things your account cannot')

    @web.before_request
    def body_limit():
        limit = BODY_LIMITS.get((request.method, request.path))
        if request.method == 'POST' and re.fullmatch(r'/api/devices/[^/]+/report', request.path):     # a route with a name in it, as long as the others in the language
            limit = MAX_LONG_TEXT
        if request.method == 'PUT' and re.fullmatch(r'/api/cloudinit/templates/[^/]+', request.path):     # a template: 64 KiB of fields, which JSON escaping can grow
            limit = MAX_LONG_TEXT
        if request.method == 'POST' and re.fullmatch(r'/api/setup/servers/[0-9a-f]{32}/retry', request.path):    # a password per server again
            limit = 256 << 10
        if request.method == 'POST' and re.fullmatch(r'/api/console/sessions/[a-f0-9]{24}/input', request.path):
            limit = MAX_CONSOLE_INPUT
        if limit:
            request.max_content_length = limit

    @web.after_request
    def headers(resp: Response):
        for k, v in SECURITY_HEADERS.items():
            resp.headers.setdefault(k, v)
        resp.headers['Server'] = 'StorageForge'
        for value in g.pop('idle_cookies', None) or ():     # the sign-in service's answer to the idle sign-out (idle_signout)
            resp.headers.add('Set-Cookie', value)
        if ACCESS_LOG == 'all' or (ACCESS_LOG == 'changes' and (request.method not in ('GET', 'HEAD') or resp.status_code >= 500
                                                                  or resp.status_code == 429)):
            errlog.say(f'{request.remote_addr} {request.method} {routes_setup.log_path(request.path)} {resp.status_code}')   # never an invite's token
        return resp

    @web.errorhandler(Exception)
    def on_error(exc):
        if isinstance(exc, HTTPException):
            return jsonify(error=exc.description), exc.code
        if isinstance(exc, HostKeyNeeded):   # the UI shows the fingerprint, then POSTs /api/hostkey/confirm and retries
            return jsonify(error=str(exc), hostkey=exc.as_dict()), 409
        if isinstance(exc, (ValueError, VaultError)):
            return jsonify(error=str(exc)), 400
        if isinstance(exc, Busy):
            return jsonify(error=str(exc), busy=True), 503, {'Retry-After': str(exc.retry_after)}
        if isinstance(exc, folderwork.OutOfMemory):     # not a 503: the page would ask again and again, and the answer stays the same for a while
            return jsonify(error=str(exc), memory=exc.details), 507
        if database_short(exc):
            errlog.trace()                    # kept, so a database that is short again and again can be seen and given more
            return jsonify(error='the database is short of resources for a moment: this is asked for again shortly', busy=True), 503, {'Retry-After': '2'}
        if isinstance(exc, LookupError) and not isinstance(exc, (KeyError, IndexError)):     # "no such deploy", from a route with no handler of its own
            return jsonify(error=str(exc)), 404
        errlog.trace()
        return jsonify(error=f'internal error: {type(exc).__name__}'), 500

    def actor() -> str:
        return f'web:{current_user.username}' if current_user.is_authenticated else f'web:{request.remote_addr}'

    def arg_num(name: str, default, lo, hi, kind=int):
        """A numeric query argument held to [lo, hi]: a negative LIMIT means "no limit" in SQLite."""
        raw = request.args.get(name)
        try:
            v = kind(raw) if raw not in (None, '') else default
        except ValueError:
            raise ValueError(f'{name} must be a number') from None
        if v != v or v in (float('inf'), float('-inf')):        # nan, inf
            raise ValueError(f'{name} must be a number')
        return max(lo, min(v, hi))

    def arg_num_of(body: dict, name: str, default: int, lo: int, hi: int) -> int:
        try:
            return max(lo, min(int(body.get(name, default)), hi))
        except (TypeError, ValueError):
            return default

    def json_body() -> dict:
        # JSON only: a cross-site form cannot send application/json without a CORS preflight, which we never grant.
        body = request.get_json(silent=True) if request.is_json else None
        if not isinstance(body, dict):
            raise ValueError('expected a JSON object body')
        return body

    # pages: only /login without a session; the app and planner pages and their scripts need one
    def page(name):
        resp = branding.page(STATIC, name, conn())      # the operator's name, logo and icon written in (white label); no-store
        off = features.off(conn()) if current_user.is_authenticated else ()     # the sign-in page says nothing of it
        if off:                                         # what is turned off, for the page to hide from its first paint (features.py)
            resp.set_data(resp.get_data(as_text=True).replace('<html lang="en">', f'<html lang="en" data-off="{" ".join(sorted(off))}">', 1))
        return resp

    def safe_next(value: str | None) -> str:
        # a path on this site only: "//evil" or "/\\evil" would leave it
        return value if value and re.fullmatch(r'/(?![/\\])[^\s]*', value) else '/'

    def to_login():
        """A page asked for without a sign-in. Through the proxy that does not happen (it sends the browser to the portal first); here it
        is a request that came around it, or the break-glass socket's own sign-in page."""
        if g.get('refused'):
            return Response(g.refused, status=403, mimetype='text/plain')
        if breakglass_mode:
            return redirect('/login?' + urlencode({'next': request.full_path.rstrip('?')}))
        if g.get('idle_out'):             # signed out for being idle: the sign-in service's sign-out, then its sign-in, then back here
            return redirect(SIGN_OUT + '?' + urlencode({'rd': request.url}))
        return redirect(SIGN_IN + '?' + urlencode({'rd': request.url}))

    @web.get('/')
    @web.get('/index.html')
    def index():
        return app_page('index.html')

    @web.get('/planner')
    def planner():
        return app_page('planner.html')

    @web.get('/manage')
    def manage_page():
        return app_page('manage.html')

    @web.get('/security')
    def security_page():
        return app_page('security.html')

    @web.get('/logs')
    def logs_page():
        return app_page('logs.html')

    @web.get('/datacenter')
    def datacenter_page():
        return app_page('datacenter.html')

    @web.get('/workloads')
    def workloads_page():
        return app_page('workloads.html')

    @web.get('/admin')
    def admin_page():
        return app_page('admin.html')

    @web.get('/api/cli/catalog')
    @login_required
    def api_cli_catalog():
        from .cli_catalog import catalog
        return jsonify(commands=catalog())

    @web.get('/admin/users')
    def admin_users_page():
        if not current_user.is_authenticated:
            return to_login()
        if not ({'users.manage', 'roles.manage'} & current_user.permissions):
            return abort(403)
        return page('admin.html')

    PAGE_NEED = {
        'index.html': 'hosts.view',
        'planner.html': 'hosts.view',
        'manage.html': 'devices.view',
        'security.html': 'security.view',
        'workloads.html': 'workloads.view',
        'logs.html': 'hostlogs.view',
        'datacenter.html': 'hosts.view',
        'admin.html': 'hosts.view',
    }
    PAGE_ORDER = (
        ('hosts.view', '/'),
        ('devices.view', '/manage'),
        ('security.view', '/security'),
        ('workloads.view', '/workloads'),
        ('hostlogs.view', '/logs'),
    )

    def app_page(name):
        if not current_user.is_authenticated:
            return to_login()
        need = PAGE_NEED.get(name, 'hosts.view')
        if need in current_user.permissions:
            return page(name)
        off = features.off(conn())
        for perm, href in PAGE_ORDER:
            if perm in current_user.permissions and features.page_feature(href) not in off:
                return redirect(href)
        return redirect('/search')

    @web.get('/search')
    def search_page():
        return page('search.html') if current_user.is_authenticated else to_login()

    @web.get('/console')
    def console_page():
        if not current_user.is_authenticated:
            return to_login()
        if 'console.open' not in current_user.permissions:
            return redirect('/')
        resp = page('console.html')
        resp.headers['Content-Security-Policy'] = CONSOLE_CSP
        return resp

    @web.get('/login')
    def login_page():
        """The break-glass socket's sign-in page (a one-time code). Elsewhere signing in is the portal's: an old bookmark goes home."""
        if not breakglass_mode or current_user.is_authenticated:
            return redirect(safe_next(request.args.get('next')))
        return page('login.html')

    @web.get('/<any("login.js", "style.css", "tokens.css", "components.css", "window.css", "favicon.svg"):name>')
    def public_static(name):
        if name == 'login.js' and not breakglass_mode:
            abort(404)
        resp = send_from_directory(STATIC, name, max_age=0)
        resp.headers['Cache-Control'] = 'no-cache'
        return resp

    @web.get('/<any("locales.js", "i18n.js", "session.js", "kernel.js", "chrome.js", "ui.js", "router.js", "canvas.js", "search.js", "app.js", "topology.js", "checks.js", "copiesview.js", "moves.js", "changes.js", "filemap.js", "gitview.js", "rebuildview.js", "osinstallview.js", "desktopview.js", "dockerview.js", "infraview.js", "toolboxview.js", "sfnetview.js", "sfnetrulesview.js", "ringview.js", "lockdownview.js", "mapview.js", "netscanview.js", "netdash.js", "topoview.js", "manage.js", "winbox.js", "manage.css", "securitymore.js", "sshcaview.js", "secretsview.js", "hostusersview.js", "apiconnview.js", "deployaccess.js", "deployview.js", "sharewiz.js", "edgewizard.js", "sfnetdevicesview.js", "mgmtgwview.js", "tasks.js", "scheduler.js", "planner.js", "planner.css", "securityview.js", "malwareview.js", "securitypage.js", "hostlogsview.js", "logspage.js", "datacenterview.js", "hostpathsview.js", "preupdateview.js", "adminview.js", "setupview.js", "adminpage.js", "featuresview.js", "commandforms.js", "notifyview.js", "enclaveview.js", "agentview.js", "consoleview.js", "xterm.js", "xterm.css", "addon-fit.js", "fsbrowse.js", "workloads.js", "workloads.css", "stepfields.js", "workloadwiz.js", "cloudinitwiz.js", "pqsshview.js", "cryptoinventoryview.js", "wlcapture.js", "vmcopy.js", "wlactions.js"):name>')
    @login_required
    def static(name):
        resp = send_from_directory(STATIC, name, max_age=0)
        resp.headers['Cache-Control'] = 'no-cache'
        return resp

    def portal_name() -> str:
        """What the sign-in portal is called: the operator's name, else the address browsers open (as Authelia's own config has it)."""
        here = authelia.site_of(request.host, signin_names or [])
        return branding.name(conn()) or (here[0] if here else '') or authelia.site(authelia.folder()).get('domain') or request.host.split(':')[0]

    @web.get('/sign-in/locales/<lang>/<ns>.json')
    def portal_locale(lang, ns):
        """The sign-in portal's text with no product name in it (authelia.portal_text): the proxy sends /authelia/locales/ here."""
        ca = authelia.tls_folder(authelia.folder()) / 'authelia.crt'
        got = authelia.portal_text(lang, ns, portal_name(), send=web.config.get('SF_AUTHELIA_SEND'), cafile=ca if ca.exists() else None)
        if got is None:
            abort(404)
        resp = jsonify(got)
        resp.headers['Cache-Control'] = 'no-cache'
        return resp

    @web.get('/sign-in/manifest.json')
    def portal_manifest():
        resp = jsonify(authelia.portal_manifest(portal_name()))
        resp.headers['Content-Type'] = 'application/manifest+json'
        resp.headers['Cache-Control'] = 'no-cache'
        return resp

    @web.get('/healthz')
    def healthz():
        checks = {}
        try:
            c = conn()
            c.scalar('SELECT 1')
            checks['database'] = 'ok'
            checks['vault'] = 'initialised' if c.scalar('SELECT count(*) FROM vault_meta') else 'not initialised'
            checks['users'] = users.count(c)
        except Exception as exc:
            checks['database'] = f'error: {type(exc).__name__}'
        checks['worker'] = 'ok' if all(w.is_alive() for w in core.workers) else 'dead'
        healthy = checks.get('database') == 'ok' and checks['worker'] == 'ok'
        code = 200 if healthy else 503
        # details (version, users, vault state) only for the container's own HEALTHCHECK and signed-in users
        local = request.remote_addr in ('127.0.0.1', '::1') and 'X-Forwarded-For' not in request.headers
        if not (local or current_user.is_authenticated):
            return jsonify(status='ok' if healthy else 'unhealthy'), code
        return jsonify(status='ok' if healthy else 'unhealthy', version=__version__, **checks), code

    def tls_seen() -> dict:
        """The TLS group and protocol of this request as the proxy negotiated them; 'unknown' unless it came through the proxy."""
        return pqtls.of_request(request.environ, request.headers)

    # session: signing in and out is the sign-in service's; here, this browser's own confirmation, and its idle sign-out (idle_signout)
    @web.post('/api/logout')
    def api_logout():
        """Ends this browser's session here (its confirmation and route key). The sign-in service's session is ended at SIGN_OUT.
        {"idle": true}: the page's idle clock ran out (session.js), so it ends as the server's own idle sign-out does (idle_signout)."""
        body = request.get_json(silent=True) if request.is_json else None
        if breakglass_mode:
            bg_sessions.pop(session.get('sid') or '', None)
        elif isinstance(body, dict) and body.get('idle') is True and session.get('who') and session.get('sid'):
            idle_signout(session['who'], users.auth_hash(request.cookies.get(authelia.COOKIE)), 'page')
        else:
            users.end_session(conn(), session.get('sid'))
        session.clear()
        return jsonify(ok=True, signout='/login' if breakglass_mode else SIGN_OUT)

    def per_person() -> str:
        return f'reauth:{current_user.username}' if current_user.is_authenticated else f'reauth:{request.remote_addr}'

    def not_taken(resp: Response) -> bool:
        return resp.status_code == 403

    @web.post('/api/reauth/webauthn')
    @login_required
    @limiter.limit(REAUTH_LIMIT, key_func=per_person, error_message='too many tries; try again later')
    def api_reauth_webauthn():
        """The sign-in service's security key challenge, for the POST /api/reauth that follows."""
        el = elevation()
        try:
            return handed_on(jsonify(el.webauthn_options(request.cookies.get(authelia.COOKIE, ''), request.remote_addr or '')), el)
        except authelia.AutheliaError as exc:
            return handed_on(jsonify(error=str(exc)), el), 409

    @web.post('/api/reauth')
    @login_required
    @limiter.limit(REAUTH_LIMIT, key_func=per_person, deduct_when=not_taken, error_message='too many failed confirmations; try again later')
    def api_reauth():
        """A fresh second factor, handed to the sign-in service with this person's session there (authelia.Elevation). Only its OK
        counts; the password is never asked here. route_code: true also gives this browser its route key (routecode.py)."""
        body = json_body()
        if breakglass.is_breakglass(current_user):
            taken, el, method = True, None, 'breakglass'
        else:
            taken, el, method = second_factor(body)
        if taken is None:
            return jsonify(error='confirm it is you: method totp with a code, or webauthn with a security key'), 400
        core.audit(conn(), actor(), 'web.reauth', 'ok' if taken else 'denied', None, {'method': method})
        if not taken:
            resp = jsonify(error='the sign-in service did not take that: try a new code', reconfirm_failed=True)
            return (handed_on(resp, el) if el else resp), 403
        session['auth_at'] = int(time.time())
        out = {'ok': True, 'username': current_user.username, 'role': current_user.role, 'until': session['auth_at'] + REAUTH_WINDOW}
        if body.get('route_code') is True:          # a browser that will send the code of the moment on sensitive requests (routecode.py)
            session['rc'] = 1
            out.update(routecode.issued(session_secret, session))
        resp = jsonify(out)
        return handed_on(resp, el) if el else resp

    if breakglass_mode:
        @web.post('/api/breakglass')
        @limiter.limit(BREAKGLASS_LIMIT, deduct_when=lambda r: r.status_code == 403, error_message='too many tries; try again later')
        def api_breakglass():
            """A one-time code from `storageforge-index breakglass` opens a session as the break-glass admin until the code's time is up."""
            until = breakglass.redeem(conn(), str(json_body().get('code') or ''))
            core.audit(conn(), 'web:' + breakglass.USERNAME, 'web.breakglass', 'ok' if until else 'denied', None, {'listener': 'socket'})
            if not until:
                return jsonify(error='that code is not valid: it may have run out or been used. Make a new one on the machine'), 403
            session.clear()
            sid = secrets.token_urlsafe(32)
            for old_sid in [k for k, end in bg_sessions.items() if end <= time.time()]:
                del bg_sessions[old_sid]
            bg_sessions[sid] = int(until)
            session.update(bg_until=until, who=breakglass.USERNAME, sid=sid, login_at=int(time.time()),
                           auth_at=int(time.time()), rc=0)
            return jsonify(username=breakglass.USERNAME, until=until)

    def idle_state() -> dict:
        """The idle sign-out, for the page: its minutes, and when this session ends unless a person uses it (epoch seconds)."""
        if breakglass_mode:
            return {'idle_minutes': None, 'idle_ends': None}
        minutes = users.idle_minutes(conn())
        use = users.session_use(conn(), session.get('sid'), current_user.user_id) if current_user.is_authenticated else None
        return {'idle_minutes': minutes, 'idle_ends': (use[0] + minutes * 60) if use else None}

    def me():
        bg = breakglass.is_breakglass(current_user)
        return dict(**idle_state(), site=site.name(conn()), username=current_user.username, role=current_user.role, permissions=sorted(current_user.permissions),
                    session_ends=session.get('bg_until') if bg else None, breakglass=bg, signout='/login' if breakglass_mode else SIGN_OUT,
                    confirmed_until=(session.get('auth_at', 0) + REAUTH_WINDOW) if fresh() and not bg else None, tls=tls_seen(), features_off=sorted(features.off(conn())))

    @web.get('/api/me')
    @login_required
    def api_me():
        return jsonify(me())

    @web.post(STAY)
    @login_required
    def api_session_alive():
        """A person is here (input on the page, or "Stay signed in"), so this session's idle time starts again. signed_in has counted
        it already (is_use); again here without the write limit, so the page's clock and this one start from the same moment."""
        users.touch_session(conn(), session.get('sid'), every=0)
        return jsonify(ok=True, **idle_state())

    # the idle sign-out's length: an admin's setting, changed with a fresh second factor and audited
    @web.get('/api/settings/session')
    @login_required
    def api_session_settings():
        return jsonify(idle_minutes=users.idle_minutes(conn()), default=users.IDLE_MINUTES, range=list(users.IDLE_RANGE))

    @web.put('/api/settings/session')
    @login_required
    @password_confirmed
    def api_session_settings_save():
        wanted = json_body().get('idle_minutes')
        was = users.idle_minutes(conn())
        try:
            got = users.set_idle_minutes(conn(), wanted, actor())
        except users.UserError as exc:
            core.audit(conn(), actor(), 'settings.session', 'denied', None, {'idle_minutes': wanted if isinstance(wanted, int) else None, 'why': str(exc)})
            return jsonify(error=str(exc)), 400
        core.audit(conn(), actor(), 'settings.session', 'ok', None, {'idle_minutes': got, 'was': was})
        return jsonify(idle_minutes=got, default=users.IDLE_MINUTES, range=list(users.IDLE_RANGE))

    @web.get('/api/version')
    @login_required
    def api_version():
        return jsonify(selfupdate.status())

    @web.post('/api/version/check')
    @login_required
    @limiter.limit('6 per minute', key_func=lambda: f'version-check:{current_user.get_id()}')
    def api_version_check():
        before = selfupdate.status()
        after = selfupdate.check()
        if (before['latest'], bool(before['error'])) != (after['latest'], bool(after['error'])):
            core.alerts_wake.set()
        core.audit(conn(), actor(), 'version.check', 'ok', None, {'latest': after.get('latest'), 'error': bool(after.get('error'))})
        return jsonify(after)

    def audited(action: str, res: dict, **detail):
        """The answer to a host action that took a mode: audit what it did, wake the alert loop, 200 when it went well, else 409.
        Previews change nothing and run nothing, so they leave no row."""
        if res.get('mode') != 'preview':
            core.audit(conn(), actor(), action, 'ok' if res.get('ok') else 'failed', res.get('host'), {**detail, 'mode': res.get('mode'), 'run': res.get('run_id')})
        core.alerts_wake.set()
        return jsonify(res), 200 if res.get('ok') else 409

    def download(text, filename: str, mimetype: str = 'text/x-shellscript'):
        """A file the browser saves rather than shows: a script by default."""
        return Response(text, mimetype=mimetype, headers={'Content-Disposition': f'attachment; filename="{filename}"'})

    ctx = SimpleNamespace(reauth_limit=REAUTH_LIMIT, second_factor=second_factor, handed_on=handed_on, breakglass_mode=breakglass_mode, core=core, db=db, limiter=limiter, conn=conn, actor=actor, need=need, may_hand_out=may_hand_out, json_body=json_body,
                          arg_num=arg_num, password_stale=password_stale, password_confirmed=password_confirmed,
                          need_for_commands=lambda c, kind, ref: need_for_commands(c, kind, ref), audited=audited, download=download,
                          proxied=lambda: identity.identity(request.environ, request.headers, trusted), elevation=elevation)
    routes_accounts.register(web, ctx)
    routes_hostusers.register(web, ctx)
    routecode.register(web, ctx, session_secret)

    # data
    @web.get('/api/hosts')
    @login_required
    def api_hosts():
        c = conn()
        rows = c.dicts('SELECT hostname, ip_address AS ip, os_info AS os, last_scanned_at FROM hosts ORDER BY hostname')
        graph_hosts = [r[0] for r in c.all("SELECT label FROM graph_nodes WHERE kind = 'Host' AND host IS NOT NULL ORDER BY label")]
        indexed = [r | {'last_scanned_at': epoch(r['last_scanned_at'])} for r in rows]
        s_id, j_id, n_id, ev_id, open_n, open_last = c.all("""SELECT
            (SELECT coalesce(max(scan_id), 0) FROM scans WHERE status <> 'running'),
            (SELECT coalesce(max(job_id), 0) FROM scan_jobs WHERE status NOT IN ('queued', 'running')),
            (SELECT coalesce(max(scan_id), 0) FROM network_scans WHERE status <> 'running'),
            (SELECT coalesce(max(event_id), 0) FROM notification_events),
            (SELECT count(*) FROM alerts WHERE state = 'open'),
            (SELECT coalesce(max(last_at), 0) FROM alerts WHERE state = 'open')""")[0]
        last_ts = max((h['last_scanned_at'] or 0 for h in indexed), default=0)
        return jsonify(indexed=indexed, graph=graph_hosts,
                       scan_mark=f'{s_id}:{j_id}:{n_id}:{len(indexed)}:{last_ts}',
                       notif_mark=f'{ev_id}:{open_n}:{open_last}')

    @web.delete('/api/hosts/<name>')
    @login_required
    @password_confirmed
    def api_host_retire(name):
        host = core.canonical(conn(), name)
        try:
            gone = retire.retire(conn(), host, request.args.get('keep_design', '').strip().lower() in ('1', 'true', 'yes', 'on'))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        except ValueError as exc:
            return jsonify(error=str(exc)), 409
        core.audit(conn(), actor(), 'hosts.retire', 'ok', host, gone)
        core.alerts_wake.set()
        return jsonify(host=host, removed=gone)

    @web.route('/api/hosts/<name>/schedule', methods=['GET', 'PUT'])
    @login_required
    def api_host_schedule(name):
        host = core.canonical(conn(), name)
        if not conn().scalar('SELECT 1 FROM hosts WHERE hostname = :h', {'h': host}):
            return jsonify(error=f'{name} has not been scanned'), 404
        if request.method == 'PUT':
            from .cli import parse_age
            body = json_body()
            quiet = str(body.get('quiet_hours') or '').strip() or None
            m = QUIET_RE.fullmatch(quiet or '')
            if quiet and not (m and int(m[1]) < 24 and int(m[2]) < 24 and m[1] != m[2]):
                raise ValueError('quiet hours look like 22-6: from 22:00 up to 06:00')
            try:
                every = parse_age(str(body['interval'])) if body.get('interval') else None
            except Exception:
                raise ValueError('give the interval like 90m, 6h or 1d') from None
            conn().execute('UPDATE hosts SET scan_interval = :i, quiet_hours = :q WHERE hostname = :h', {'i': every, 'q': quiet, 'h': host})
            core.audit(conn(), actor(), 'hosts.schedule', 'ok', host, {'interval': every, 'quiet_hours': quiet})
        every, quiet = conn().all('SELECT scan_interval, quiet_hours FROM hosts WHERE hostname = :h', {'h': host})[0]
        return jsonify(host=host, interval=every, quiet_hours=quiet)

    @web.get('/api/graph')
    @login_required
    def api_graph():
        return Response(json.dumps(graph.load(conn(), request.args.get('host') or None), default=str),
                        mimetype='application/json')

    @web.get('/api/canvas')
    @login_required
    def api_canvas():
        host = request.args.get('host') or None
        name = f'{host or "network"}.canvas'.replace('/', '_').replace('"', '')
        return Response(canvas.dumps(graph.load(conn(), host), canvas.extras(conn(), host)), mimetype='application/json',
                        headers={'Content-Disposition': f'attachment; filename="{name}"'})

    @web.get('/api/search')
    @login_required
    def api_search():
        import argparse
        from .cli import parse_age
        q = request.args
        hosts_arg = [h.strip() for h in q.getlist('host') if h.strip()]
        exts_raw = q.get('exts') or ''
        exts = [e.strip().lstrip('.').lower() for e in exts_raw.split(',') if e.strip()]
        sort = q.get('sort') if q.get('sort') in ('path', 'name', 'size', 'mtime', 'host') else 'path'
        desc = str(q.get('desc') or '').lower() in ('1', 'true', 'yes', 'on')
        def _age(key):
            raw = q.get(key)
            if not raw:
                return None
            try:
                return parse_age(raw)
            except argparse.ArgumentTypeError as exc:
                raise ValueError(str(exc)) from None
        sq = SearchQuery(pattern=q.get('q') or None, hosts=hosts_arg,
                         size_gt=parse_size(q['size_gt']) if q.get('size_gt') else None,
                         size_lt=parse_size(q['size_lt']) if q.get('size_lt') else None,
                         ftype=q.get('type') if q.get('type') in ('f', 'd', 'l') else None,
                         exts=exts,
                         under=q.get('under') or None,
                         path_contains=q.get('path_contains') or None,
                         newer_than=_age('newer_than'),
                         older_than=_age('older_than'),
                         limit=arg_num('limit', 100, 1, 500), sort=sort, desc=desc)
        if not (sq.pattern or sq.size_gt or sq.size_lt or sq.under or sq.exts or sq.path_contains or sq.newer_than or sq.older_than):
            raise ValueError('give q, size_gt, size_lt, exts, under, path_contains, newer_than or older_than')
        return Response(json.dumps({'results': run_search(db, conn(), sq)}, default=str), mimetype='application/json')

    @web.get('/api/search/hosts')
    @login_required
    def api_search_hosts():
        return jsonify(hosts=[r[0] for r in conn().all('SELECT hostname FROM hosts ORDER BY hostname')])

    @web.get('/api/jobs')
    @login_required
    def api_jobs():
        rows = conn().dicts("""SELECT job_id, host, requested_by, status, queued_at, started_at, finished_at, result_json AS result
                               FROM scan_jobs ORDER BY job_id DESC LIMIT 50""")
        jobs = [r | {'result': json.loads(r['result'] or 'null')} for r in rows]
        waiting = sorted(j['job_id'] for j in jobs if j['status'] == 'queued')
        for j in jobs:
            live = core.progress.get(j['job_id'])
            if j['status'] == 'running' and live is not None:
                j['progress'] = live.snapshot()
            elif j['status'] == 'queued':
                j['ahead'] = waiting.index(j['job_id'])          # scans that will start before this one
        return jsonify(jobs=jobs)

    @web.get('/api/audit')
    @login_required
    def api_audit():
        limit = arg_num('limit', 100, 1, 1000)
        return Response(json.dumps({'entries': AuditLog(db, conn(), None).tail(limit)}, default=str),
                        mimetype='application/json')

    @web.get('/api/audit/verify')
    @login_required
    def api_audit_verify():
        with Vault(db, conn()).unlock() as v:
            log = AuditLog(db, conn(), v.audit_key)
            ok, n, bad = log.verify()
            weak = log.unkeyed()                 # keyless entries after keyed ones: rewritable by a database writer
            head = log.head_check()              # with the key enclave: whether the log still ends where the enclave last signed it
        return jsonify(valid=ok and head.get('ok') is not False, entries_checked=n, first_bad_id=bad, head=head, **weak)

    def log_filter():
        a = request.args
        return logbook.clean_filter(a.get('host'), a.get('sources'), a.get('outcomes'), a.get('q'), a.get('since'), a.get('until'))

    @web.get('/api/log')
    @login_required
    def api_log():
        return Response(json.dumps(logbook.page(conn(), log_filter(), arg_num('limit', 100, 1, 500), arg_num('offset', 0, 0, logbook.MAX_EXPORT)),
                                   default=str), mimetype='application/json')

    @web.get('/api/log/output')
    @login_required
    def api_log_output():
        return jsonify(id=request.args.get('id', ''), output=logbook.output_of(conn(), request.args.get('id', '')))

    @web.get('/api/log/export')
    @login_required
    def api_log_export():
        f, fmt = log_filter(), request.args.get('format') or 'csv'
        text, n = logbook.export(conn(), f, fmt, request.args.get('output') in ('1', 'true'))
        core.audit(conn(), actor(), 'log.export', 'ok', f['host'], {'format': fmt, 'entries': n, 'q': f['q'],
                                                                    'sources': sorted(f['sources']), 'outcomes': sorted(f['outcomes'])})
        mime, ext = logbook.FORMATS[fmt]
        stamp = time.strftime('%Y%m%d-%H%M%S', time.gmtime())
        return Response(text, mimetype=mime.split(';')[0], headers={
            'Content-Disposition': f'attachment; filename="storageforge-log-{stamp}.{ext}"', 'X-Content-Type-Options': 'nosniff'})

    def hostlog_filter():
        a = request.args
        return hostlogs.clean_filter(a.get('host'), a.get('unit'), a.get('level'), a.get('q'), a.get('since'), a.get('until'))

    @web.get('/api/hostlogs')
    @login_required
    def api_hostlogs():
        return jsonify(hostlogs.page(conn(), hostlog_filter(), arg_num('limit', 100, 1, 500), arg_num('offset', 0, 0, hostlogs.MAX_EXPORT)))

    @web.get('/api/hostlogs/status')
    @login_required
    def api_hostlogs_status():
        return jsonify(hosts=hostlogs.status(conn(), request.args.get('host') or None))

    @web.get('/api/hostlogs/counts')
    @login_required
    def api_hostlogs_counts():
        a = request.args
        return jsonify(hostlogs.counts(conn(), hostlogs.range_filter(a.get('host'), a.get('since'), a.get('until'))))

    @web.get('/api/hostlogs/units')
    @login_required
    def api_hostlogs_units():
        host = hostlogs.range_filter(request.args.get('host'))['host']
        return jsonify(host=host, units=hostlogs.units(conn(), host))

    @web.get('/api/hostlogs/export')
    @login_required
    def api_hostlogs_export():
        f, fmt = hostlog_filter(), request.args.get('format') or 'csv'
        text, n = hostlogs.export(conn(), f, fmt)
        core.audit(conn(), actor(), 'hostlogs.export', 'ok', f['host'], {'format': fmt, 'lines': n, 'q': f['q'], 'unit': f['unit'], 'level': f['level']})
        mime, ext = hostlogs.FORMATS[fmt]
        stamp = time.strftime('%Y%m%d-%H%M%S', time.gmtime())
        return Response(text, mimetype=mime.split(';')[0], headers={
            'Content-Disposition': f'attachment; filename="storageforge-hostlogs-{stamp}.{ext}"', 'X-Content-Type-Options': 'nosniff'})

    @web.post('/api/scan')
    @login_required
    def api_scan():
        host = str(json_body().get('host', '')).strip()
        if not host or len(host) > 253 or any(c.isspace() for c in host):
            raise ValueError('body must be {"host": "<hostname or IP>"}')
        jid = core.enqueue(host, actor())
        core.audit(conn(), actor(), 'api.scan.request', 'info', host, {'job_id': jid})
        return jsonify(job_id=jid), 202

    @web.post('/api/scan/all')
    @login_required
    def api_scan_all():
        json_body()
        jobs = {h: core.enqueue(h, actor()) for h in core.bound_hosts()}
        core.audit(conn(), actor(), 'api.scan.request_all', 'info', None, {'jobs': jobs})
        return jsonify(jobs=jobs), 202

    # vault keys: generate, install with ssh-copy-id, bind
    @web.get('/api/keys')
    @login_required
    def api_keys():
        v = Vault(db, conn())
        keys = [k | {'public_key': v.public_key(k['name'])} for k in v.list_keys()]
        bindings = [b | {'deploy_managed': deploy.managed_binding(b)} for b in v.bindings()]
        return jsonify(keys=keys, bindings=bindings)

    @web.delete('/api/keys/<name>')
    @login_required
    @password_confirmed
    def api_key_remove(name):
        v = Vault(db, conn())
        with conn().tx():
            fp = v.lock_key_for_removal(name)
            if fp is None:
                return jsonify(error=f'no key named {name!r}'), 404
            count = conn().scalar('SELECT count(*) FROM key_bindings WHERE key_id = (SELECT key_id FROM ssh_keys WHERE name = :n)', {'n': name})
            if count:
                return jsonify(error=f'{name} still has {count} binding(s): remove them first'), 409
            v.remove_key(name)
        core.audit(conn(), actor(), 'vault.key.remove', 'ok', None, {'name': name, 'fingerprint': fp})
        return jsonify(removed=name)

    UI_ACTIONS = ('scan', 'checksum', 'console')        # deploy bindings belong to Deploy → access, which makes and removes them

    def binding_actions(body) -> str:
        wanted = body.get('actions')
        if not isinstance(wanted, list) or not wanted or not all(isinstance(a, str) for a in wanted):
            raise ValueError('actions must be a list: scan, checksum, console')
        bad = set(wanted) - set(UI_ACTIONS)
        if bad:
            raise ValueError(f'actions here are scan, checksum and console, not {", ".join(sorted(bad))}')
        if 'console' in wanted and 'console.open' not in current_user.permissions:
            abort(403, description='a binding for the console opens a shell: your account cannot open consoles, so it cannot allow one')
        if 'checksum' in wanted and 'scan' not in wanted:
            raise ValueError('checksum scans are scans: allow scan too')
        return ','.join(a for a in UI_ACTIONS if a in wanted)

    @web.post('/api/bindings')
    @login_required
    @password_confirmed
    def api_binding_add():
        body = json_body()
        name, host, user = (str(body.get(k, '')).strip() for k in ('key', 'host', 'user'))
        port = int(body.get('port') or 22)
        actions = binding_actions(body)
        v = Vault(db, conn())
        if v.pattern_kind(host) == 'host':
            keyinstall.validate(host, user, port)
        elif not re.fullmatch(r'[A-Za-z0-9.*?\[\]:/-]{1,253}', host):
            raise ValueError('host must be a hostname, an IP address, a glob such as nas-* or a CIDR such as 10.0.0.0/24')
        else:
            keyinstall.validate('x', user, port)
        if next((b for b in v.bindings() if b['key'] == name and b['pattern'] == host and b['user'] == user), None):
            return jsonify(error=f'{name} is already bound to {user}@{host}: change what that binding allows instead'), 409
        bid = v.bind(name, host, user, port, actions)
        core.audit(conn(), actor(), 'vault.bind', 'ok', host, {'key': name, 'user': user, 'port': port, 'binding_id': bid, 'actions': actions})
        return jsonify(binding_id=bid, actions=actions)

    @web.put('/api/bindings/<int:binding_id>')
    @login_required
    @password_confirmed
    def api_binding_actions(binding_id):
        v = Vault(db, conn())
        b = next((x for x in v.bindings() if x['binding_id'] == binding_id), None)
        if not b:
            return jsonify(error=f'no binding #{binding_id}'), 404
        if b['key'] == deploy.DEPLOY_KEY or 'deploy' in b['actions'].split(','):
            return jsonify(error='a deploy binding is changed from Deploy → access, not here'), 409
        actions = binding_actions(json_body())
        v.set_actions(binding_id, actions)
        core.audit(conn(), actor(), 'vault.bind.actions', 'ok', b['pattern'], {'key': b['key'], 'user': b['user'], 'binding_id': binding_id,
                                                                            'was': b['actions'], 'actions': actions})
        return jsonify(binding_id=binding_id, actions=actions)

    @web.delete('/api/bindings/<int:binding_id>')
    @login_required
    @password_confirmed
    def api_binding_remove(binding_id):
        v = Vault(db, conn())
        with conn().tx():
            b = next((x for x in v.bindings() if x['binding_id'] == binding_id), None)
            if not b:
                return jsonify(error=f'no binding #{binding_id}'), 404
            if deploy.managed_binding(b):
                return jsonify(error='Remove signed deploy access for this host in Admin → Connections.'), 409
            v.unbind(binding_id)
        core.audit(conn(), actor(), 'vault.unbind', 'ok', b['pattern'], {'key': b['key'], 'user': b['user']})
        return jsonify(removed=binding_id)

    @web.post('/api/keys')
    @login_required
    def api_key_generate():
        body = json_body()
        name, kind = str(body.get('name', '')).strip(), str(body.get('type') or 'ed25519')
        if not KEY_NAME.fullmatch(name):
            raise ValueError('key name: letters, digits, . _ - only (max 64)')
        if kind != 'ed25519':
            raise ValueError('type must be ed25519')
        if conn().scalar('SELECT 1 FROM ssh_keys WHERE name = :n', {'n': name}):
            raise ValueError(f'a key named {name!r} already exists')
        with Vault(db, conn()).unlock() as v:
            info = v.generate_key(name, kind)
        core.audit(conn(), actor(), 'vault.key.generate', 'ok', None,
                   {'name': name, 'type': info['type'], 'fingerprint': info['fingerprint']})
        return jsonify(info), 201

    @web.post('/api/keys/install')
    @login_required
    @password_confirmed
    @limiter.limit(INSTALL_LIMIT, key_func=lambda: f'install:{current_user.get_id()}')
    def api_key_install():
        body = json_body()
        name, host, user = (str(body.get(k, '')).strip() for k in ('key', 'host', 'user'))
        password = str(body.get('password', ''))
        port = int(body.get('port') or 22)
        keyinstall.validate(host, user, port)
        # what it may be bound for is checked before any password goes anywhere (console takes console.open)
        wanted = binding_actions({'actions': ['scan'] + (['checksum'] if body.get('checksum') else []) + (['console'] if body.get('console') else [])}) \
            if body.get('bind') else None
        try:      # the same install the Setup page's servers in bulk make, host by host (hostbatch.py)
            return jsonify(keyinstall.install_vault_key(db, conn(), name, host, user, password, port, bind=wanted, actor=actor(),
                                                        audit=lambda *a: core.audit(conn(), *a)))
        except keyinstall.InstallError as exc:
            return jsonify(error=str(exc)), 502
        finally:
            del password

    @web.post('/api/hostkey/confirm')
    @login_required
    @password_confirmed
    def api_hostkey_confirm():
        body = json_body()
        host, fp = str(body.get('host', '')).strip(), str(body.get('fingerprint', '')).strip()
        port = int(body.get('port') or 22)
        if not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}', fp):
            raise ValueError('fingerprint must look like SHA256:… (43 characters)')
        res = hostkeys.confirm(conn(), host, port, fp, actor())
        core.audit(conn(), actor(), 'ssh.hostkey.confirm', 'ok', host, {'port': port, 'fingerprint': fp})
        return jsonify(res)

    # planner designs (storageforge/v1 blueprints)
    @web.get('/api/access')
    @login_required
    def api_access():
        return jsonify(hosts=access.status(conn(), request.args.get('host') or None))

    @web.get('/api/access/script')
    @login_required
    def api_access_script():
        host = request.args.get('host', '').strip()
        user = request.args.get('user', '').strip()
        if host and not user:
            with Vault(db, conn()).unlock() as v:
                user = v.resolve(connect_address(conn(), host), 'scan').user
        if not user:
            raise ValueError('give host (to use its scan user) or user')
        script = (access.remove_script if request.args.get('remove') else access.setup_script)(user)
        return jsonify(user=user, script=script, readonly_dir=access.READONLY_DIR, group=access.GROUP)

    @web.post('/api/access/grant')
    @login_required
    @password_confirmed
    @limiter.limit(INSTALL_LIMIT, key_func=lambda: f'grant:{current_user.get_id()}')
    def api_access_grant():
        body = json_body()
        host, admin = str(body.get('host', '')).strip(), str(body.get('admin_user') or '').strip() or None
        password, remove = str(body.get('password', '')), bool(body.get('remove'))
        keyinstall.validate(host, admin or 'root', 22)
        action = 'access.revoke' if remove else 'access.grant'
        try:
            res = access.grant(db, conn(), host, password, admin, remove, str(body.get('admin_key') or '').strip() or None)
        except (RemoteError, subprocess.TimeoutExpired) as exc:
            msg = str(exc) if isinstance(exc, RemoteError) else 'timed out'
            core.audit(conn(), actor(), action, 'failed', host, {'via': admin, 'error': msg})
            return jsonify(error=msg), 502
        finally:
            del password
        core.audit(conn(), actor(), action, 'ok', host, {'user': res['user'], 'via': res['via'], 'passwordless': res.get('passwordless')})
        return jsonify(res)

    @web.get('/api/browse')
    @login_required
    def api_browse():
        return jsonify(moves.browse(conn(), request.args.get('host', ''), request.args.get('path') or '/'))

    @web.get('/api/moves')
    @login_required
    def api_moves():
        return jsonify(plans=moves.list_plans(conn()), backup=moves.backup_form())

    @web.post('/api/moves')
    @login_required
    def api_moves_create():
        body = json_body()
        if moves.has_raw_hooks(moves.normalize(body)):
            need('hosts.command')
        pid = moves.save_plan(conn(), body, actor())
        core.audit(conn(), actor(), 'moves.save', 'ok', None, {'plan': pid})
        return jsonify(moves.get_plan(conn(), pid)), 201

    @web.route('/api/moves/<int:plan_id>', methods=['GET', 'PUT', 'DELETE'])
    @login_required
    def api_move(plan_id):
        try:
            if request.method == 'PUT':
                body = json_body()
                if moves.has_raw_hooks(moves.normalize(body)) or moves.has_raw_hooks(moves.get_plan(conn(), plan_id)):
                    need('hosts.command')
                moves.save_plan(conn(), body, actor(), plan_id)
                core.audit(conn(), actor(), 'moves.save', 'ok', None, {'plan': plan_id})
            elif request.method == 'DELETE':
                moves.get_plan(conn(), plan_id)
                if [d for d in deploy.deployed(conn(), kind='jobs') if d['ref'] == f'p{plan_id}']:
                    return jsonify(error='this plan has jobs deployed on hosts: remove them first (Deploy tab → Remove from hosts)'), 409
                moves.delete_plan(conn(), plan_id)
                core.audit(conn(), actor(), 'moves.delete', 'ok', None, {'plan': plan_id})
                return jsonify(deleted=plan_id)
            return jsonify(moves.get_plan(conn(), plan_id))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.post('/api/moves/<int:plan_id>/copy')
    @login_required
    def api_move_copy(plan_id):
        try:
            if moves.has_raw_hooks(moves.get_plan(conn(), plan_id)):
                need('hosts.command')
            pid = moves.copy_plan(conn(), plan_id, actor())
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        core.audit(conn(), actor(), 'moves.save', 'ok', None, {'plan': pid, 'copied_from': plan_id})
        return jsonify(moves.get_plan(conn(), pid)), 201

    @web.post('/api/moves/check')
    @login_required
    def api_moves_check():
        return jsonify(moves.check(conn(), moves.normalize(json_body())))

    @web.get('/api/moves/<int:plan_id>/script')
    @login_required
    def api_move_script(plan_id):
        try:
            plan = moves.get_plan(conn(), plan_id)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        name = moves.slug(plan['name']) + '.sh'
        core.audit(conn(), actor(), 'moves.script', 'ok', None, {'plan': plan_id})
        from . import pqallow
        allows = {}
        text = moves.script(conn(), plan, allows=allows)
        pqallow.handed_out(conn(), allows)       # run by hand, its timers may be installed: what they allow is added, never taken away
        return download(text, name)

    @web.get('/api/capacity')
    @login_required
    def api_capacity():
        return jsonify(mounts=trends(conn(), request.args.get('host') or None))

    @web.get('/api/file-changes')
    @login_required
    def api_file_changes():
        host = request.args.get('host', '').strip()
        if not host:
            raise ValueError('give host')
        scan = request.args.get('scan')
        limit = arg_num('limit', 20000, 1, 200000, int)
        info, rows = run_changes(conn(), host, int(scan) if scan else None, limit)
        folders: dict[str, dict] = {}
        for r in rows:       # a 50,000-file npm install is one line, not a page
            parts = r['path'].lstrip('/').split('/')
            top = '/' + '/'.join(parts[:3 if len(parts) > 3 else max(1, len(parts) - 1)])
            f = folders.setdefault(top, {'folder': top, 'added': 0, 'modified': 0, 'deleted': 0, 'delta': 0})
            f[r['change']] += 1
            f['delta'] += (r['new_size'] or 0) - (r['old_size'] or 0)
        return jsonify(scan=info, folders=sorted(folders.values(), key=lambda f: -(f['added'] + f['modified'] + f['deleted']))[:500], truncated=len(rows) >= limit)

    @web.get('/api/dupes')
    @login_required
    def api_dupes():
        host, min_size = request.args.get('host') or None, parse_size(request.args.get('min_size') or '1MiB')
        groups = run_dupes(conn(), host, min_size, arg_num('limit', 50, 1, 500, int))
        checksummed = bool(groups) or bool(conn().scalar('SELECT 1 FROM file_records WHERE checksum_hash IS NOT NULL LIMIT 1'))
        return jsonify(groups=groups, checksummed=checksummed, **dupes_totals(conn(), host, min_size))

    @web.get('/api/git')
    @login_required
    def api_git():
        return jsonify(gitrepos.listing(conn(), request.args.get('host') or None, bool(request.args.get('all'))))

    @web.route('/api/git/ignore', methods=['GET', 'PUT'])
    @login_required
    def api_git_ignore():
        if request.method == 'PUT':
            body = json_body()
            paths = body.get('paths')
            if not isinstance(paths, list) or not all(isinstance(x, str) for x in paths):
                return jsonify(error='paths must be a list of path fragments'), 400
            gitrepos.save_ignore(conn(), str(body.get('host') or ''), paths, actor())
            core.audit(conn(), actor(), 'git.ignore', 'ok', str(body.get('host') or '') or None, {'paths': len(paths)})
        return jsonify(ignore=gitrepos.ignore_lists(conn()), builtin=list(gitrepos.NOISE))

    @web.post('/api/git/survey')
    @login_required
    def api_git_survey():
        body = (request.get_json(silent=True) or {}) if request.is_json else {}
        host = body.get('host') or request.args.get('host')
        if not host:
            hosts = [r[0] for r in conn().all('SELECT hostname FROM hosts ORDER BY hostname')]
            results = []
            for h in hosts:
                try:
                    results.append(gitrepos.survey_host(db, h, actor()))
                except Exception as exc:
                    results.append({'host': h, 'error': str(exc), 'repos': 0})
            core.audit(conn(), actor(), 'git.survey', 'ok', None, {'count': len(hosts)})
            return jsonify(results=results, repos=gitrepos.listing(conn())['repos'])
        try:
            res = gitrepos.survey_host(db, host, actor())
            core.audit(conn(), actor(), 'git.survey', 'ok', host, {'repos': res.get('repos', 0)})
            return jsonify(res)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        except Exception as exc:
            return jsonify(error=str(exc)), 502

    routes_git.register(web, ctx)
    routes_clamav.register(web, ctx)
    routes_notifications.register(web, ctx)
    routes_enclave.register(web, ctx)
    routes_logrules.register(web, ctx)
    routes_secplus.register(web, ctx)      # first: it gives the others ctx.step_up
    routes_security.register(web, ctx)
    routes_infra.register(web, ctx)
    routes_network.register(web, ctx)
    routes_sshca.register(web, ctx)
    routes_secrets.register(web, ctx)     # the secret store, under Keys
    routes_apiconn.register(web, ctx)     # platform API connections, under Keys
    routes_edge.register(web, ctx)        # the edge controller: its status, the deploy wizard's plan, adoption
    routes_agent.register(web, ctx)
    routes_planner.register(web, ctx)
    routes_datacenter.register(web, ctx)   # the Datacenter page: overview, locations and notes
    routes_hostpaths.register(web, ctx)    # a host's paths: the addresses it is reached at, in order
    routes_preupdate.register(web, ctx)    # a host's pre-update snapshots: policy, records, restore steps
    routes_access.register(web, ctx)       # access rules and lists, and the StorageForge network's default deny and Traffic tab
    routes_ring.register(web, ctx)         # relay paths of the storage network (ringpath.py)
    routes_lockdown.register(web, ctx)     # administration only over the storage network, observe first (lockdown.py)
    routes_sfnetdevices.register(web, ctx)  # operator devices on the StorageForge network: enrol, revoke, profiles, their plan
    routes_mgmtgw.register(web, ctx)  # management gateways, their BMCs' checklists, their plan; ros-service-from on a RouterOS device
    routes_workloads.register(web, ctx)    # placement, captures and drift, exports (0.5.11)
    routes_toolbox.register(web, ctx)      # the Toolbox: catalog, installs, adapters (0.5.12)
    routes_cloudinit.register(web, ctx)    # cloud-init templates (0.6.10)
    routes_pq.register(web, ctx)           # post-quantum SSH key exchange: policy, exceptions, Check now (pqpolicy.py)
    routes_branding.register(web, ctx)     # the operator's own name, logo and favicon (white label), and the licences About shows
    routes_features.register(web, ctx)     # the feature switches of Admin → Features
    routes_setup.register(web, ctx)        # the setup wizard: invites, the public invite page, the web authority's downloads

    # ── Web key rotation (after routes_secplus.register so ctx.step_up is set) ──
    rotation_runs: dict[tuple, dict] = {}
    rotation_lock = threading.Lock()

    def _prune_rotation_runs(now: float):
        stale = [k for k, v in rotation_runs.items() if now - v['at'] > 1800]
        for k in stale:
            rotation_runs.pop(k, None)

    @web.get('/api/keys/rotation')
    @login_required
    def api_keys_rotation_plan():
        from . import rotation
        p = rotation.plan(db, conn())
        hide = routes_pq.hidden(current_user.permissions)
        if 'host' in hide:
            redacted = []
            for k in p['keys']:
                redacted.append({
                    'key': k['key'],
                    'fingerprint': k['fingerprint'],
                    'hosts': [],
                    'hosts_count': len(k['hosts']),
                    'elsewhere': [],
                    'elsewhere_count': len(k['elsewhere']),
                    'hosts_hidden': True,
                    'managed': k['managed'],
                })
            p = {**p, 'keys': redacted, 'hosts_hidden': True}
        else:
            p = {**p, 'hosts_hidden': False,
                 'keys': [{**k, 'hosts_count': len(k['hosts']), 'elsewhere_count': len(k['elsewhere']), 'hosts_hidden': False} for k in p['keys']]}
        return jsonify(p)

    @web.post('/api/keys/rotation')
    @login_required
    @password_confirmed
    @ctx.step_up
    def api_keys_rotation_apply():
        from . import rotation, webauthn
        if 'hosts.view' not in current_user.permissions:
            return jsonify(error='hosts.view is required to rotate keys'), 403
        body = json_body()
        only_raw = body.get('only')
        only: set[str] | None = None
        if only_raw is not None:
            if not isinstance(only_raw, list) or not all(isinstance(x, str) and x.strip() for x in only_raw):
                raise ValueError('only must be a list of key names')
            only = {x.strip() for x in only_raw}
            if not only:
                raise ValueError('select at least one key to rotate')
        run_id = str(body.get('run_id') or '').strip()
        run_key = (current_user.user_id, run_id or tuple(sorted(only or ())))
        now = time.time()
        with rotation_lock:
            _prune_rotation_runs(now)
            state = rotation_runs.setdefault(run_key, {'rotated': set(), 'at': now})
            state['at'] = now
            already = set(state['rotated'])

        def _fresh() -> bool:
            if time.time() - session.get('auth_at', 0) > REAUTH_WINDOW:
                return False
            if webauthn.required(conn(), current_user.username) and (time.time() - session.get('webauthn_at', 0) > webauthn.FRESH):
                return False
            return True

        def _on_rotated(name: str, _res: dict):
            with rotation_lock:
                if run_key in rotation_runs:
                    rotation_runs[run_key]['rotated'].add(name)
                    rotation_runs[run_key]['at'] = time.time()

        res = rotation.apply(db, conn(), actor(), None, only=only, skip=already, check_fresh=_fresh,
                             on_rotated=_on_rotated, keep_session=session.get('sid'))
        if not res.get('partial'):
            with rotation_lock:
                rotation_runs.pop(run_key, None)
        core.audit(conn(), actor(), 'keys.rotate', 'info' if res.get('partial') else 'ok', None,
                   {'partial': bool(res.get('partial')), 'rotated': res.get('rotated') or [], 'remaining': res.get('remaining') or [],
                    'sessions_ended': res.get('sessions_ended', 0), 'invites_revoked': res.get('invites_revoked', 0)})
        if run_id:
            res['run_id'] = run_id
        return jsonify(res)

    @web.get('/api/shares/protocols')
    @login_required
    def api_shares_protocols():
        """The protocols a share can be deployed with beyond NFS and SMB, with the fields the wizard shows for each (netshares.py), plus SMB option fields."""
        shares.protocols()
        return jsonify(
            protocols=[netshares.DRIVERS[k].public() for k in netshares.keys()],
            smb={'key': 'SMB', 'fields': [f.public() for f in shares.SMB_FIELDS], 'mount_fields': [f.public() for f in shares.SMB_MOUNT_FIELDS]},
        )

    @web.get('/api/shares/check')
    @login_required
    def api_shares_check():
        try:
            return jsonify(shares.check(conn(), request.args.get('host', '')))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.get('/api/shares/script')
    @login_required
    def api_shares_script():
        host = request.args.get('host', '')
        from . import pqallow
        allows = {}
        try:
            text = shares.script(conn(), host, allows=allows)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        pqallow.handed_out(conn(), allows)       # it may be run by hand: what its mounts allow is added, never taken away
        core.audit(conn(), actor(), 'shares.script', 'ok', host, {})
        return download(text, f'shares-{moves.host_slug(host)}.sh')

    @web.post('/api/shares/validate')
    @login_required
    def api_shares_validate():
        body = json_body()
        idx = body.get('index')
        try:
            return jsonify(shares.validate(conn(), str(body.get('host', '')), body.get('export') or {},
                                           None if idx is None else int(idx), body.get('was') or None, bool(body.get('takeover'))))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.route('/api/shares', methods=['POST', 'DELETE'])
    @login_required
    def api_shares_save():
        try:
            if request.method == 'DELETE':
                host, idx = request.args.get('host', ''), int(request.args.get('index', -1))
                was = {k: request.args[k] for k in ('protocol', 'name', 'path') if k in request.args} or None
                res = shares.remove_export(db, conn(), host, idx, was, actor())
                core.audit(conn(), actor(), 'shares.remove', 'ok', host, {'index': idx, **({'queued': res['queued']} if res['queued'] else {})})
                return jsonify(res)
            body = json_body()
            idx = body.get('index')
            res = shares.save_export(db, conn(), str(body.get('host', '')), body.get('export') or {},
                                     None if idx is None else int(idx), actor(), body.get('was') or None, bool(body.get('takeover')))
            core.audit(conn(), actor(), 'shares.save', 'ok', res['host'],
                       {'index': res['index'], 'path': res['export']['path'], 'proto': res['export']['protocol'],
                        **({'takeover': res['export']['takeover']} if body.get('takeover') else {})})
            return jsonify(res)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.route('/api/shares/old', methods=['GET', 'POST', 'DELETE'])
    @login_required
    def api_shares_old():
        """The old shares a scan found in a host's own config (/etc/exports, smb.conf): removing one queues it in the design, and the
        next shares deploy takes it out (oldshares.py)."""
        try:
            if request.method == 'GET':
                return jsonify(oldshares.listing(conn(), request.args.get('host', '')))
            if request.method == 'DELETE':
                host = request.args.get('host', '')
                res = oldshares.unqueue(db, conn(), host, {k: request.args[k] for k in ('protocol', 'name', 'path') if k in request.args})
                core.audit(conn(), actor(), 'shares.remove_old.keep', 'ok', res['host'], res['kept'])
                return jsonify(res)
            body = json_body()
            res = oldshares.queue(db, conn(), str(body.get('host', '')), body.get('shares'), actor())
            core.audit(conn(), actor(), 'shares.remove_old', 'ok', res['host'], {'shares': res['queued']})
            return jsonify(res)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.get('/api/fs/browse')
    @login_required
    def api_fs_browse():
        try:
            host, path = request.args.get('host', ''), request.args.get('path') or '/'
            index = kept_dir_index() if request.args.get('brief') else None    # still being built or a scan is running: read the tables
            return jsonify(fsmap.listing(conn(), host, path, index) if index is not None else fsmap.browse(conn(), host, path))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.route('/api/tasks', methods=['GET', 'POST'])
    @login_required
    def api_tasks():
        c = conn()
        if request.method == 'POST':
            body = json_body()
            if tasks.has_command(tasks.normalize(body)):
                need('hosts.command')
            tid = tasks.save_task(c, body, actor())
            core.audit(c, actor(), 'tasks.save', 'ok', None, {'task': tid})
            return jsonify(tasks.get_task(c, tid)), 201
        return jsonify(tasks=tasks.list_tasks(c), types=tasks.TYPES, categories=tasks.CATEGORIES,
                       templates=tasks.TEMPLATES, schedules=tasks.SCHEDULES, installed=tasks.installed(c))

    @web.route('/api/tasks/<int:task_id>', methods=['GET', 'PUT', 'DELETE'])
    @login_required
    def api_task(task_id):
        c = conn()
        try:
            if request.method == 'PUT':
                body = json_body()
                if tasks.has_command(tasks.normalize(body)) or tasks.has_command(tasks.get_task(c, task_id)):
                    need('hosts.command')
                tasks.save_task(c, body, actor(), task_id)
                core.audit(c, actor(), 'tasks.save', 'ok', None, {'task': task_id})
            elif request.method == 'DELETE':
                t = tasks.get_task(c, task_id)
                if tasks.installed(c).get(moves.slug(t['name'])):
                    return jsonify(error='this task is installed on a host: uninstall it first'), 409
                tasks.delete_task(c, task_id)
                core.audit(c, actor(), 'tasks.delete', 'ok', None, {'task': task_id})
                return jsonify(deleted=task_id)
            return jsonify(tasks.get_task(c, task_id))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.post('/api/tasks/check')
    @login_required
    def api_tasks_check():
        return jsonify(tasks.check(conn(), json_body()))

    @web.post('/api/tasks/script')
    @login_required
    def api_tasks_script():
        body = json_body()
        name = 'task-' + moves.slug(str(body.get('name') or 'task')) + '.sh'
        core.audit(conn(), actor(), 'tasks.script', 'ok', None, {'task': body.get('id'), 'name': body.get('name')})
        return download(tasks.script(conn(), body), name)       # the task comes from the body: nothing of it is recorded (pqallow)

    @web.get('/api/disks')
    @login_required
    def api_disks():
        from . import steps_storage
        return jsonify(hosts=steps_storage.disks_of(conn(), request.args.get('host') or None))

    @web.get('/api/changes/types')
    @login_required
    def api_change_types():
        return jsonify(types=changes.TYPES)

    @web.get('/api/changes')
    @login_required
    def api_changes():
        return jsonify(plans=changes.list_plans(conn()))

    @web.post('/api/changes')
    @login_required
    def api_changes_create():
        pid = changes.save_plan(conn(), json_body(), actor(), typed=True)
        core.audit(conn(), actor(), 'changes.save', 'ok', None, {'plan': pid})
        return jsonify(changes.get_plan(conn(), pid)), 201

    @web.route('/api/changes/<int:plan_id>', methods=['GET', 'PUT', 'DELETE'])
    @login_required
    def api_change(plan_id):
        try:
            if request.method == 'PUT':
                changes.save_plan(conn(), json_body(), actor(), plan_id, typed=True)
                core.audit(conn(), actor(), 'changes.save', 'ok', None, {'plan': plan_id})
            elif request.method == 'DELETE':
                changes.get_plan(conn(), plan_id)
                changes.delete_plan(conn(), plan_id)
                core.audit(conn(), actor(), 'changes.delete', 'ok', None, {'plan': plan_id})
                return jsonify(deleted=plan_id)
            return jsonify(changes.titled(changes.get_plan(conn(), plan_id)))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.post('/api/changes/<int:plan_id>/ran')
    @login_required
    def api_change_mark_ran(plan_id):
        try:
            plan = changes.mark_ran(conn(), plan_id, actor())
            core.audit(conn(), actor(), 'changes.ran', 'ok', None, {'plan': plan_id})
            return jsonify(plan)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.get('/api/vm/images')
    @login_required
    def api_vm_images():
        from . import steps_vm
        return jsonify(images=[{'key': k, 'label': r[0], 'url': r[1], 'checksums': r[2], 'osinfo': r[3], 'distro': r[4], 'version': r[5]}
                               for k, r in steps_vm.IMAGES.items()])

    @web.get('/api/vm/specs')
    @login_required
    def api_vm_specs():
        from . import steps_vm
        return jsonify(specs=steps_vm.specs(conn()), fields=list(steps_vm.SPEC_FIELDS))

    @web.route('/api/vm/specs/<name>', methods=['PUT', 'DELETE'])
    @login_required
    def api_vm_spec(name):
        from . import steps_vm
        try:
            if request.method == 'DELETE':
                steps_vm.delete_spec(conn(), name, actor())
                core.audit(conn(), actor(), 'vm.spec.delete', 'ok', None, {'spec': name})
                return jsonify(deleted=name)
            sp = steps_vm.save_spec(conn(), name, json_body(), actor())
            core.audit(conn(), actor(), 'vm.spec.save', 'ok', None, {'spec': name})
            return jsonify(sp)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    def _vm_copy(b: dict) -> dict:
        from . import steps_kvm
        return steps_kvm.copy_plan(conn(), str(b.get('source') or ''), str(b.get('name') or ''), str(b.get('target') or ''),
                                   name=str(b.get('as') or ''), pool=str(b.get('pool') or ''), live=b.get('live') is True, start=b.get('start') is True,
                                   keep_macs=b.get('keep_macs') is True, network=str(b.get('network') or ''))

    @web.post('/api/vm/copy/preview')
    @login_required
    def api_vm_copy_preview():
        try:
            plan = _vm_copy(json_body())
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        return jsonify(plan=plan, check=changes.check(conn(), {k: v for k, v in plan.items() if k != 'skipped'}))

    @web.post('/api/vm/copy')
    @login_required
    def api_vm_copy():
        b = json_body()
        try:
            plan = _vm_copy(b)
            pid = changes.save_plan(conn(), {'name': plan['name'], 'tasks': plan['tasks'],
                                             'notes': 'Made by Copy to another host. ' + (f'Not copied: {", ".join(plan["skipped"])} (not disks). ' if plan['skipped'] else '')}, actor())
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        core.audit(conn(), actor(), 'vm.copy.plan', 'ok', plan['tasks'][1]['host'], {'plan': pid, 'source': plan['tasks'][0]['host'], 'vm': plan['tasks'][0]['params']['name']})
        return jsonify(id=pid, plan=plan, check=changes.check(conn(), changes.get_plan(conn(), pid))), 201

    def _clone_args(b: dict) -> dict:
        files = b.get('files') or 'none'
        mapping = b.get('map') or 'auto'
        if mapping != 'auto' and (not isinstance(mapping, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in mapping.items())):
            raise ValueError('map is {"/dev/source-disk": "/dev/target-disk"}, {"/source/mount": "/dev/target-disk"} or "auto"')
        return dict(packages=b.get('packages', True) is not False, skip=b.get('skip') or '', accounts=b.get('accounts', True) is not False,
                    shares=b.get('shares', True) is not False, storage=mapping, files=files if isinstance(files, (str, list)) else 'none',
                    mode=b.get('mode') or 'test', snapshots=b.get('snapshots', True) is not False,
                    services=b.get('services', True) is not False)

    @web.post('/api/clone/preview')
    @login_required
    def api_clone_preview():
        from . import clone
        b = json_body()
        try:
            built = clone.build(conn(), str(b.get('source') or ''), str(b.get('target') or ''), **_clone_args(b))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        # each step with its own title, which the page shows as the list of what the copy does
        built['plans'] = {k: (p if k == 'files' else changes.titled(p)) for k, p in built['plans'].items()}
        return jsonify(built)

    @web.post('/api/clone')
    @login_required
    def api_clone_save():
        from . import clone
        b = json_body()
        try:
            built = clone.build(conn(), str(b.get('source') or ''), str(b.get('target') or ''), **_clone_args(b))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        # the risks were shown in the preview, and each must be named here as accepted, so none is saved unseen
        open_ids = sorted({r['id'] for r in built['risks'] if r['level'] in ('crit', 'warn')} - set(b.get('accept') or []))
        if open_ids:
            return jsonify(error='accept each risk first', open=open_ids, risks=built['risks']), 409
        saved = clone.save(conn(), built, actor(), accepted=sorted(b.get('accept') or []))
        core.audit(conn(), actor(), 'clone.save', 'ok', built['target'], {'source': built['source'], 'plans': saved, 'accepted': sorted(b.get('accept') or [])})
        return jsonify(saved=saved, **built), 201

    @web.get('/api/clone/report')
    @login_required
    def api_clone_report():
        from . import clone
        source, target = request.args.get('source', '').strip(), request.args.get('target', '').strip()
        try:
            return jsonify(clone.report(conn(), source, target, request.args.get('before', type=int)))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.post('/api/clone/cutover')
    @login_required
    def api_clone_cutover():
        from . import clone
        b = json_body()
        try:
            res = clone.cutover(conn(), str(b.get('source') or ''), str(b.get('target') or ''), actor())
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        core.audit(conn(), actor(), 'clone.cutover', 'ok', res['target'], {'source': res['source'], 'plan': res['plan_id']})
        return jsonify(res), 201

    @web.post('/api/clone/image')
    @login_required
    def api_clone_image():
        from . import clone
        b = json_body()
        try:
            res = clone.disk_image(conn(), str(b.get('source') or ''), str(b.get('dest') or '/var/lib/libvirt/images/host.qcow2'),
                                   source_dev=str(b.get('source_dev') or '/dev/vda'), fmt=str(b.get('format') or 'qcow2'),
                                   fix_boot=b.get('fix_boot', True) is not False, live_target=str(b.get('live_target') or '/dev/sda'), actor=actor())
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        core.audit(conn(), actor(), 'clone.image', 'ok', res['source'], {'plan': res['plan_id'], 'dest': res['dest']})
        return jsonify(res), 201

    # ── consoles: a terminal on a host or VM (console.py). Each session is the opener's alone, in the audit log, and
    # recorded in full when recording is on. The browser long-polls for output: no WebSocket, so a plain proxy works.
    @web.get('/api/console/hosts/<host>')
    @login_required
    def api_console_host(host):
        from . import console
        try:
            rs = console.routes(conn(), host)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        from . import agentmonitor
        return jsonify(host=host, routes=rs, serial=console.serial_via(conn(), host), viewer=console.viewer(conn(), host),
                       recording=console.settings(conn())['record'], open=console.mine(current_user.username),
                       monitoring_only=agentmonitor.monitoring_only(conn(), host))      # SSH turned on for the session (agentconsole.py)

    @web.post('/api/console/sessions')
    @login_required
    @password_confirmed
    def api_console_open():
        from . import console
        b = json_body()
        host, kind, route = str(b.get('host') or ''), str(b.get('kind') or 'ssh'), str(b.get('route') or 'auto')
        from . import overlays
        if route not in ('auto', 'lan', *overlays.LABELS):
            return jsonify(error='route is auto, lan or a private network: ' + ', '.join(overlays.LABELS)), 400
        who = actor()

        def audit(action, detail):       # also from the session's own thread, when it ends: a connection of its own
            c = core.db.connect()
            try:
                core.audit(c, who, action, 'ok', host, detail)
            finally:
                c.close()
        try:
            s = console.open_session(core.db, conn(), owner=current_user.username, host=host, kind=kind, route=route,
                                     cols=arg_num_of(b, 'cols', 80, 20, 500), rows=arg_num_of(b, 'rows', 24, 5, 200), audit=audit,
                                     user=str(b.get('user') or '')[:32] or None)     # a monitoring-only host: the account (agentconsole.py)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        except (console.ConsoleError, ValueError) as exc:
            core.audit(conn(), who, 'console.open', 'failed', host, {'kind': kind, 'route': route, 'error': str(exc)[:300]})
            return jsonify(error=str(exc)), 409
        return jsonify(s.info()), 201

    def _console(sid):
        from . import console
        return console.get(sid, current_user.username)

    @web.get('/api/console/sessions/<sid>/output')
    @login_required
    def api_console_output(sid):
        import base64
        try:
            s = _console(sid)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        got = s.read_after(arg_num('after', 0, 0, 2**62), wait=arg_num('wait', 20, 0, 25))
        resp = jsonify(data=base64.b64encode(got['data']).decode(), next=got['next'], closed=got['closed'], gap=got['gap'])
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    @web.post('/api/console/sessions/<sid>/input')
    @login_required
    def api_console_input(sid):
        import base64
        from . import console
        try:
            s = _console(sid)
            data = base64.b64decode(str(json_body().get('data') or ''), validate=True)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        except ValueError:
            return jsonify(error='data is base64'), 400
        if len(data) > 65536:
            return jsonify(error='at most 64 KiB at a time'), 413
        try:
            s.write(data)
        except console.ConsoleError as exc:
            return jsonify(error=str(exc)), 409
        return jsonify(ok=True)

    @web.post('/api/console/sessions/<sid>/resize')
    @login_required
    def api_console_resize(sid):
        try:
            s = _console(sid)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        b = json_body()
        s.resize(arg_num_of(b, 'cols', 80, 20, 500), arg_num_of(b, 'rows', 24, 5, 200))
        return jsonify(ok=True)

    @web.delete('/api/console/sessions/<sid>')
    @login_required
    def api_console_close(sid):
        try:
            s = _console(sid)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        s.close('closed in the browser')
        return jsonify(ok=True)

    @web.get('/api/console/settings')
    @login_required
    def api_console_settings():
        from . import console
        return jsonify(console.settings(conn()))

    @web.put('/api/console/settings')
    @login_required
    @password_confirmed
    def api_console_settings_save():
        from . import console
        try:
            body = json_body()
            if not isinstance(body.get('record', False), bool):
                raise ValueError('record')
            s = console.save_settings(conn(), body, actor())
        except ValueError:
            return jsonify(error='record is true or false, keep_days a number of days'), 400
        core.audit(conn(), actor(), 'console.settings', 'ok', None, s)
        return jsonify(s)

    @web.get('/api/console/recordings')
    @login_required
    def api_console_recordings():
        from . import console
        return jsonify(recordings=console.recordings(conn()))

    @web.get('/api/console/recordings/<name>')
    @login_required
    def api_console_recording(name):
        from . import console
        try:
            p = console.recording_path(name)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        core.audit(conn(), actor(), 'console.recording_read', 'ok', None, {'name': name})
        resp = send_from_directory(p.parent, p.name, as_attachment=True, download_name=p.name, mimetype='application/x-asciicast')
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    @web.post('/api/changes/check')
    @login_required
    def api_changes_check():
        return jsonify(changes.check(conn(), changes.normalize(changes.prepare(conn(), json_body()))))

    @web.get('/api/changes/<int:plan_id>/<any("script", "ansible"):kind>')
    @login_required
    def api_change_out(plan_id, kind):
        try:
            plan = changes.get_plan(conn(), plan_id)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        from . import pqallow
        allows = {}
        text = changes.script(conn(), plan, allows=allows) if kind == 'script' else changes.ansible(conn(), plan)
        pqallow.handed_out(conn(), allows if kind == 'script' else changes.allows_of(conn(), plan))      # it may be run by hand
        name = f'changes-{moves.slug(plan["name"])}.' + ('sh' if kind == 'script' else 'yml')
        core.audit(conn(), actor(), f'changes.{kind}', 'ok', None, {'plan': plan_id})
        return download(text, name, 'text/x-shellscript' if kind == 'script' else 'application/yaml')

    @web.get('/api/docker')
    @login_required
    def api_docker():
        return jsonify(hosts=docker.listing(conn(), request.args.get('host') or None))

    @web.get('/api/docker/usage')
    @login_required
    def api_docker_usage():
        host, path = request.args.get('host') or None, request.args.get('path') or ''
        if path:
            if not host:
                raise ValueError('give host with path')
            return jsonify(usage=docker.users_of(conn(), host, path))
        return jsonify(usage=docker.usage(conn(), host))

    # ── deployments ───────────────────────────────────────────────────
    @web.get('/api/deploy')
    @login_required
    def api_deploy():
        c = conn()
        return jsonify(access=deploy.access(c), jobs=jobs.overview(c), deployed=deploy.deployed(c), checks=preflight.stored(c),
                       groups=engine.recent(c, 25), keys=[r[0] for r in c.all('SELECT name FROM ssh_keys ORDER BY name')],
                       alerts=alerts.list_alerts(c), drift=alerts.drift(c),
                       settings=alerts.settings(c) if 'settings.manage' in current_user.permissions else alerts.public_settings(c),
                       runs=deploy.history(c, limit=30), plans=moves.list_plans(c), updates=updates.overview(c), preupdate=preupdate.overview(c),
                       share_hosts=shares.designed_hosts(c))

    @web.post('/api/deploy/setup-script')     # POST with a JSON body: it makes the deploy keys on first use
    @login_required
    def api_deploy_setup_script():
        remove = bool(json_body().get('remove'))
        core.audit(conn(), actor(), 'deploy.setup-script', 'ok', None, {})
        return download(deploy.setup_for_download(db, conn()) if not remove else deploy.remove_script(), 'storageforge-deploy-setup.sh')

    @web.get('/api/deploy/access')
    @login_required
    def api_deploy_access_list():
        return jsonify(access=deploy.access(conn()))

    @web.post('/api/deploy/access')
    @login_required
    @password_confirmed
    @limiter.limit(INSTALL_LIMIT, key_func=lambda: f'deploy-access:{current_user.get_id()}')
    def api_deploy_access():
        body = json_body()
        host, admin = str(body.get('host', '')).strip(), str(body.get('admin_user') or '').strip() or None
        password = str(body.get('password', ''))
        keyinstall.validate(host, admin or 'root', 22)
        try:
            return jsonify(deploy.enroll(db, conn(), host, password, admin, actor(), bool(body.get('remove')),
                                         str(body.get('admin_key') or '').strip() or None))
        except (RemoteError, subprocess.TimeoutExpired) as exc:
            return jsonify(error=str(exc) if isinstance(exc, RemoteError) else 'timed out'), 502
        finally:
            del password

    @web.post('/api/deploy/adopt')
    @login_required
    @password_confirmed
    def api_deploy_adopt():
        return jsonify(deploy.adopt(db, conn(), str(json_body().get('host', '')).strip(), actor()))

    def deploy_items_for(c, kind, ref, mode, options):
        """The runs of one deploy. Also what a retry rebuilds them from: each keeps its options, none its old script."""
        if kind == 'jobs':
            pid = int(ref)
            try:
                plan = moves.get_plan(c, pid)
            except LookupError:            # a deleted plan: deploying it empty removes its jobs from the hosts
                plan = {'id': pid, 'name': f'deleted plan {pid}', 'steps': []}
            if options.get('remove'):
                plan = {**plan, 'steps': []}
            return jobs.deploy_items(db, c, plan, mode, alerts.get_setting(c, 'report_url'), actor(), bool(options.get('paused')))
        if kind == 'shares':
            if options.get('fix_perms'):
                return shares.fix_perms_items(db, c, str(ref or ''), mode, actor())
            return shares.deploy_items(db, c, str(ref or ''), mode, actor())
        if kind == 'changes':
            return changes.deploy_items(db, c, changes.get_plan(c, int(ref)), mode, actor(), bool(options.get('destructive')))
        if kind == 'tasks':
            return tasks.deploy_items(db, c, tasks.get_task(c, int(ref)), mode, actor(), bool(options.get('run')), bool(options.get('remove')))
        if kind == 'schedules':
            try:
                sched = scheduler.get_schedule(c, int(ref))
            except LookupError:            # a deleted schedule: all that is left to do is take it off its hosts
                if not options.get('remove'):
                    raise ValueError(f'schedule {ref} no longer exists') from None
                return scheduler.orphan_items(db, c, int(ref), mode, actor())
            report_url = alerts.get_setting(c, 'report_url')
            return scheduler.deploy_items(db, c, sched, mode, report_url, actor(),
                                          bool(options.get('run')), bool(options.get('remove')))
        if kind == updates.KIND:
            return updates.deploy_items(c, str(ref or updates.ALL), mode)
        if kind == 'clamav':
            return clamav.deploy_items(db, c, str(ref or ''), mode, actor(), bool(options.get('run')), bool(options.get('remove')))
        if kind == 'security':
            return security.deploy_items(db, c, str(ref or ''), mode, actor(), bool(options.get('remove')), bool(options.get('rearm')))
        if kind == preupdate.KIND:
            return preupdate.deploy_items(c, str(ref or ''), mode, options)
        raise ValueError('kind is jobs, shares, changes, tasks, schedules, updates, clamav, security or preupdate')

    def need_for_commands(c, kind, ref):
        """Raw commands run as root, so deploying them takes hosts.command, whoever wrote them. Taking them off a host doesn't."""
        entry = DEPLOYABLES.get(kind)
        if not entry or not entry.holds_commands:
            return
        try:
            holds = entry.holds_commands(c, entry.load(c, ref))
        except LookupError:
            return
        if holds:
            need('hosts.command')

    def need_for_deletes(c, kind, ref):
        """What deletes by itself once deployed takes deploy.destructive: a backup job whose retention forgets snapshots at each run, as
        a lower rsnapshot count does. Taking it off a host doesn't, and a dry run deletes nothing."""
        entry = DEPLOYABLES.get(kind)
        if not entry or not entry.deletes:
            return
        try:
            deletes = entry.deletes(c, entry.load(c, ref))
        except LookupError:
            return
        if deletes:
            need('deploy.destructive')

    def second_hops(c, kind, ref):
        """Hosts this deploy's rsync blocks log in to by themselves, with the first host's own key. No signature reaches them and no run
        is recorded there, so the audit row is what says they were involved."""
        entry = DEPLOYABLES.get(kind)
        try:
            if entry and entry.second_hops:
                return entry.second_hops(c, entry.load(c, ref))
        except (LookupError, TypeError, ValueError):
            pass
        return []

    def send_receivers(c, kind, ref):
        """Hosts this deploy's sends reach. Each gets a signed run of its own, and the audit row of the deploy says which."""
        entry = DEPLOYABLES.get(kind)
        try:
            if entry and entry.receivers:
                return entry.receivers(c, entry.load(c, ref))
        except (LookupError, TypeError, ValueError):
            pass
        return []

    def need_for_deploy(c, kind, ref, mode, options):
        """What a deploy really does decides what it takes. run executes the script whatever the mode says and goes first in
        the items, so it cannot stand beside report (a dry run's permission) or remove (which needs no hosts.command)."""
        if options.get('run') and (mode != 'apply' or options.get('remove')):
            raise ValueError('run needs mode apply, and cannot be combined with remove')
        if options.get('verify') and (kind != preupdate.KIND or mode != 'apply' or options.get('remove') or options.get('run')):
            raise ValueError('verify is for pre-update snapshots, needs mode apply, and goes alone')
        if mode == 'apply':
            need('deploy.apply')
            if kind == 'security':     # the sentinel is what catches ransomware, so taking it off a host is not an ordinary deploy
                need('security.sentinel')
        if options.get('destructive'):
            need('deploy.destructive')
        if mode == 'apply' and not options.get('remove'):
            need_for_commands(c, kind, ref)
            need_for_deletes(c, kind, ref)

    def deploy_digest(c, kind, ref):
        """A fingerprint of what this deploy is made from, to tell whether a dry run still describes it."""
        entry = DEPLOYABLES.get(kind)
        if not entry or not entry.digest:
            return None
        try:
            return entry.digest(c, entry.load(c, ref))
        except LookupError:
            return None

    @web.post('/api/deploy/start')
    @login_required
    @password_confirmed
    def api_deploy_start():
        body = json_body()
        kind, mode, ref = body.get('kind'), body.get('mode', 'report'), body.get('ref')
        if mode not in ('report', 'apply'):
            raise ValueError('mode is report or apply')
        c = conn()
        options = {k: bool(body[k]) for k in ('remove', 'paused', 'destructive', 'run', 'rearm', 'fix_perms', 'verify') if body.get(k)}
        need_for_deploy(c, kind, ref, mode, options)
        # building a jobs apply stores new job tokens and retires dropped jobs. The checks below only need the hosts, so for that
        # case they look at a report build (same hosts, nothing stored) and the apply is built once they have all passed
        deferred = kind == 'jobs' and mode == 'apply'
        try:
            items = deploy_items_for(c, kind, ref, 'report' if deferred else mode, options)
        except receiving.NotEnrolled as exc:        # there is no unsigned way to a host, so this is the end of it, and the row says who asked
            core.audit(c, actor(), 'deploy.start', 'denied', None, {'kind': kind, 'ref': ref, 'mode': mode, 'receivers': exc.hosts, 'error': str(exc)[:500]})
            return jsonify(error=str(exc), hosts=exc.hosts), 409
        if not items:
            raise ValueError('nothing to deploy: no hosts are involved')
        on_hosts = [it for it in items if 'work' not in it]       # a step the controller carries out reaches no host: its connection's action list gates it
        missing = [it['host'] for it in on_hosts if not deploy.ready(c, it['host'])]
        if missing:
            return jsonify(error='set up deploy access first on: ' + ', '.join(sorted(set(missing))), hosts=sorted(set(missing))), 409
        blocked = preflight.blockers(c, [it['host'] for it in on_hosts], kind)
        if blocked:
            return jsonify(error='; '.join(f'{b["host"]}: {b["text"]}' for b in blocked), blockers=blocked), 409
        digest = deploy_digest(c, kind, ref)
        report = str(body.get('report_group') or '')
        if report and mode == 'apply':      # the dry run someone read must still describe what this applies
            seen = engine.get(c, report) if names.HEX32.fullmatch(report) else None
            if seen and seen['digest'] != digest:
                return jsonify(error='the plan changed since this dry run: run the dry run again', stale=True), 409
        if deferred:
            items = deploy_items_for(c, kind, ref, mode, options)
        who = actor()
        # every view reads the index: without a rescan, an apply that worked looks like nothing changed
        title = str(body.get('title') or f'{kind} {ref}')[:200]
        gid = deploy.start_group(db, items, who, after=lambda h: core.enqueue(h, who), title=title, **updates.group_options(kind, mode),
                                 kind=kind, ref=str(ref), mode=mode, options=options, digest=digest, report_group=report or None)
        hops, got = second_hops(c, kind, ref), send_receivers(c, kind, ref)
        core.audit(c, actor(), 'deploy.start', 'ok', None, {'kind': kind, 'ref': ref, 'mode': mode, 'group': gid, **({'second_hops': hops} if hops else {}), **({'receivers': got} if got else {})})
        return jsonify(group=gid, hosts=[it['host'] for it in items], digest=digest)

    @web.get('/api/deploy/groups')
    @login_required
    def api_deploy_groups():
        return jsonify(groups=engine.recent(conn(), arg_num('limit', 30, 1, 200), request.args.get('host') or None))

    @web.post('/api/deploy/groups/<gid>/cancel')
    @login_required
    def api_deploy_group_cancel(gid):
        if not names.HEX32.fullmatch(gid):
            raise ValueError('bad group id')
        res = engine.cancel(db, gid, actor(), bool(json_body().get('force')))
        core.audit(conn(), actor(), 'deploy.cancel', 'ok', None, {'group': gid, 'force': bool(json_body().get('force'))})
        return jsonify(res)

    @web.post('/api/deploy/groups/<gid>/retry')
    @login_required
    @password_confirmed
    def api_deploy_group_retry(gid):
        if not names.HEX32.fullmatch(gid):
            raise ValueError('bad group id')
        c = conn()
        g = engine.get(c, gid)
        if not g:
            raise LookupError('no such deploy')
        need_for_deploy(c, g['kind'], g['ref'], g['mode'], g['options'])
        if engine.running(gid):
            return jsonify(error='that deploy is still running'), 409
        if g['kind'] not in DEPLOYABLES:
            raise ValueError('only plans and designs can be retried')
        items = deploy_items_for(c, g['kind'], g['ref'], g['mode'], g['options'])
        if g['kind'] != 'jobs':       # job keys are new on every apply, so a job's two hosts must get them together. A send's too
            left = set(engine.unfinished_hosts(c, gid))
            items = [it for it in items if it['host'] in left or it['kind'] == receiving.KIND]
        if not items:
            raise ValueError('every host of that deploy finished')
        who = actor()
        new = deploy.start_group(db, items, who, after=lambda h: core.enqueue(h, who), **updates.group_options(g['kind'], g['mode']),
                                 title=g['title'], kind=g['kind'], ref=g['ref'], mode=g['mode'], options=g['options'],
                                 digest=deploy_digest(c, g['kind'], g['ref']), retry_of=gid)
        core.audit(c, who, 'deploy.retry', 'ok', None, {'group': new, 'retry_of': gid})
        return jsonify(group=new, hosts=[it['host'] for it in items], kind=g['kind'], ref=g['ref'], mode=g['mode'], title=g['title'], extra=g['options'])

    @web.post('/api/deploy/check')
    @login_required
    def api_deploy_check():
        host = str(json_body().get('host', '')).strip()
        keyinstall.validate(host, 'root', 22)
        return jsonify(preflight.host_report(db, conn(), host, actor()))

    @web.get('/api/deploy/groups/<gid>')
    @login_required
    def api_deploy_group(gid):
        if not names.HEX32.fullmatch(gid):
            raise ValueError('bad group id')
        c = conn()
        return jsonify(runs=engine.runs(c, gid), group=engine.get(c, gid))

    @web.get('/api/deploy/runs')
    @login_required
    def api_deploy_runs():
        return jsonify(runs=deploy.history(conn(), request.args.get('host') or None, arg_num('limit', 50, 1, 500)))

    @web.get('/api/deploy/runs/<int:run_id>')
    @login_required
    def api_deploy_run(run_id):
        try:
            return jsonify(deploy.output(conn(), run_id))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.get('/api/deploy/jobs')
    @login_required
    def api_deploy_jobs():
        return jsonify(jobs=[{key: j[key] for key in jobs.STATUS_FIELDS} for j in jobs.overview(conn())])

    @web.post('/api/deploy/jobs/refresh')
    @login_required
    def api_deploy_jobs_refresh():
        body = json_body()
        jid = str(body.get('job') or '').strip() or None
        c = conn()
        try:
            res = jobs.refresh_status(db, c, actor(), jid=jid)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        if res.get('ingested'):
            core.alerts_wake.set()
        if not res.get('checked'):   # no ready runner was reached through deploy.run: record the read request in audit
            core.audit(c, actor(), 'deploy.jobs-refresh', 'ok', None, {'job': jid, 'skipped': res.get('skipped') or []})
        return jsonify(res)

    @web.get('/api/deploy/job-runs')
    @login_required
    def api_deploy_job_runs():
        offset = min(2 ** 31 - 1, max(0, request.args.get('offset', 0, type=int)))
        runs = jobs.recent_runs(conn(), limit=51, offset=offset)
        return jsonify(runs=runs[:50], more=len(runs) > 50)

    @web.get('/api/deploy/jobs/<jid>')
    @login_required
    def api_deploy_job(jid):
        try:
            return jsonify(job=jobs.get(conn(), jid), runs=jobs.runs(conn(), jid, 100))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.post('/api/deploy/jobs/<jid>/<any("run", "dryrun", "verify", "check", "pause", "resume", "cutover", "log", "snapshots", "dedupe", "status"):verb>')
    @login_required
    def api_deploy_job_action(jid, verb):
        if verb not in ('dryrun', 'log', 'snapshots', 'status'):   # these only read
            stale = password_stale()
            if stale:
                return stale
        try:
            res = jobs.action(db, conn(), jid, verb, actor())
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        if res.get('ingested'):
            core.alerts_wake.set()
        return jsonify(res)

    def redraw_host(host: str):
        """The maps and the 3-2-1 matrix are built at scan time: after a job comes or goes they can't wait for the next scan."""
        scan_designs.pop(deploy.canonical(conn(), host), None)
        graph.rebuild_host(db, conn(), deploy.canonical(conn(), host))

    def job_hosts(runner: str, jid: str | None = None) -> set[str]:
        """The runner, and every scanned host its jobs (or just jid) pull from: an imported rsnapshot can back up other hosts."""
        known = {r[0].lower() for r in conn().all('SELECT hostname FROM hosts')}
        out = {runner}
        for j in jobs.overview(conn()):
            if (j['id'] == jid) if jid else fsmap.same_host(j['runner'] or '', runner):
                out |= {p['host'] for p in j.get('places') or [] if p['host'].lower() in known}
        return out

    @web.post('/api/deploy/jobs/<jid>/retention')
    @login_required
    @password_confirmed
    def api_deploy_job_retention(jid):
        retention = backadopt.retention if backadopt.is_import(jobs.get(conn(), jid)) else snapjobs.retention
        res = retention(db, conn(), jid, json_body().get('keep'), actor())
        core.audit(conn(), actor(), 'deploy.job-retention', deploy.audit_outcome(res['status']), None, {'job': jid})
        return jsonify(res)

    @web.post('/api/deploy/jobs/<jid>/edit')
    @login_required
    @password_confirmed
    def api_deploy_job_edit(jid):
        j = jobs.get(conn(), jid)
        before_hosts = job_hosts(j['runner'], jid)
        res = snapjobs.edit_job(db, conn(), jid, json_body(), actor())
        if res['status'] == 'ok':
            for h in before_hosts | job_hosts(j['runner'], jid):
                redraw_host(h)
        core.audit(conn(), actor(), 'deploy.job-edit', deploy.audit_outcome(res['status']), None, {'job': jid})
        return jsonify(res)

    @web.post('/api/deploy/jobs/<jid>/forget')
    @login_required
    @password_confirmed
    def api_deploy_job_forget(jid):
        hosts = job_hosts(jobs.get(conn(), jid)['runner'], jid)
        snapjobs.forget(conn(), jid)
        for h in hosts:
            redraw_host(h)
        core.audit(conn(), actor(), 'deploy.job-forget', 'ok', None, {'job': jid})
        return jsonify(forgotten=jid)

    @web.get('/api/deploy/snapjobs')
    @login_required
    def api_snapjobs():
        return jsonify(found=snapjobs.candidates(conn()))

    @web.get('/api/deploy/snapjobs/advice')
    @login_required
    def api_snapjobs_advice():
        return jsonify(snapjobs.advice_for(conn(), request.args.get('host', ''), request.args.get('path', '')))

    @web.post('/api/deploy/snapjobs/probe')
    @login_required
    @password_confirmed
    def api_snapjobs_probe():
        host = str(json_body().get('host', ''))
        found = snapjobs.probe(db, conn(), host, actor())
        for h in job_hosts(deploy.canonical(conn(), host)):
            redraw_host(h)
        core.audit(conn(), actor(), 'deploy.snapjobs-probe', 'ok', host, {'found': len(found)})
        return jsonify(found=snapjobs.candidates(conn()))

    @web.get('/api/deploy/backupjobs')
    @login_required
    def api_backupjobs():
        return jsonify(found=backadopt.candidates(conn()))

    @web.post('/api/deploy/backupjobs/probe')
    @login_required
    @password_confirmed
    def api_backupjobs_probe():
        host = str(json_body().get('host', ''))
        found = backadopt.probe(db, conn(), host, actor())
        core.audit(conn(), actor(), 'deploy.backupjobs-probe', 'ok', deploy.canonical(conn(), host), {'found': len(found)})
        return jsonify(found=backadopt.candidates(conn()))

    @web.post('/api/deploy/backupjobs/import')
    @login_required
    @password_confirmed
    def api_backupjobs_import():
        body = json_body()
        host, key = str(body.get('host', '')), str(body.get('key', ''))
        jid = backadopt.import_job(conn(), host, key, actor(), tool=str(body['tool']) if body.get('tool') else None)
        host = deploy.canonical(conn(), host)
        for h in job_hosts(host, jid):
            redraw_host(h)
        core.audit(conn(), actor(), 'deploy.job-import', 'ok', host, {'job': jid, 'key': key})
        return jsonify(job=jid)

    @web.post('/api/deploy/backupjobs/take-over')
    @login_required
    @password_confirmed
    def api_backupjobs_take_over():
        need('plans.edit')          # it writes a Moves plan; deploying it asks for deploy.apply again
        body = json_body()
        jid = str(body.get('job', ''))

        def text(k):
            return str(body[k]) if body.get(k) else None
        sources = body.get('sources')
        if sources is not None and (not isinstance(sources, list) or not all(isinstance(x, str) for x in sources)):
            raise ValueError('sources is a list of folders')
        creds = body.get('credentials')
        if creds is not None and (not isinstance(creds, list) or not all(isinstance(c, dict) for c in creds)):
            raise ValueError('credentials is a list of {env, secret}')
        res = backtakeover.take_over(conn(), jid, actor(), key_secret=text('key_secret'), key_file=text('key_file'), credentials=creds,
                                     sources=sources, repository=text('repository'))
        core.audit(conn(), actor(), 'deploy.job-take-over', 'ok', jobs.get(conn(), jid)['runner'], {'job': jid, 'plan': res['plan']})
        return jsonify(res)

    @web.post('/api/deploy/jobs/<jid>/give-back')
    @login_required
    @password_confirmed
    def api_deploy_job_give_back(jid):
        res = backtakeover.give_back(db, conn(), jid, actor())
        core.audit(conn(), actor(), 'deploy.job-give-back', deploy.audit_outcome(res['status']), None, {'job': jid})
        return jsonify(res)

    @web.post('/api/deploy/jobs/<jid>/restore-test')
    @login_required
    def api_deploy_job_restore_test(jid):
        """Saves a change plan, as a Toolbox action does: nothing runs until it is deployed, which asks again."""
        try:
            got = steps_restoretest.for_job(conn(), jid, json_body(), actor())
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        core.audit(conn(), actor(), 'deploy.job-restore-test', 'ok', got['tasks'][0]['host'], {'job': jid, 'plan': got['plan_id']})
        return jsonify(got), 201

    @web.post('/api/deploy/snapjobs/import')
    @login_required
    @password_confirmed
    def api_snapjobs_import():
        body = json_body()
        host, tool, config = str(body.get('host', '')), str(body.get('tool', '')), str(body.get('config', ''))
        jid = snapjobs.import_job(conn(), host, tool, config, actor())
        for h in job_hosts(deploy.canonical(conn(), host), jid):
            redraw_host(h)
        core.audit(conn(), actor(), 'deploy.job-import', 'ok', host, {'job': jid, 'tool': tool, 'config': config})
        return jsonify(job=jid)

    @web.post('/api/deploy/snapjobs/snapper')
    @login_required
    @password_confirmed
    def api_snapjobs_snapper():
        body = json_body()
        host = str(body.get('host', ''))
        res = snapjobs.create_snapper(db, conn(), host, str(body.get('path', '')), str(body.get('name', '')), actor())
        if res['status'] == 'ok':
            redraw_host(host)
        core.audit(conn(), actor(), 'deploy.snapper-create', deploy.audit_outcome(res['status']), host, {'path': body.get('path'), 'name': body.get('name')})
        return jsonify(res)

    @web.post('/api/deploy/jobs/<jid>/browse')     # POST: it runs a command on the host, so no GET can trigger it
    @login_required
    def api_deploy_job_browse(jid):
        body = json_body()
        return jsonify(jobs.browse(db, conn(), jid, str(body.get('snapshot', '')), str(body.get('path', '')), actor()))

    @web.post('/api/deploy/jobs/<jid>/restore')
    @login_required
    @password_confirmed
    def api_deploy_job_restore(jid):
        # Runs in the background (a restore can take hours): the answer is the group to poll, like a deploy's
        body = json_body()
        snapshot, rel, who = str(body.get('snapshot', '')), str(body.get('path', '')), actor()
        j, target, parent = jobs.restore_target(conn(), jid, snapshot, rel)
        from . import secretstore
        token = secretstore.presented_token()       # a backup job whose key is released at each run: released for this person

        def work(gid):
            c = db.connect()
            secretstore.present_token(token)
            try:
                jobs.restore(db, c, jid, snapshot, rel, who, gid=gid, target=target)
            finally:
                secretstore.present_token(None)
                c.close()
        gid = deploy.start_task(db, j['source'], 'restore', jid, who, work)
        return jsonify(group=gid, target=target, parent=parent), 202

    @web.route('/api/deploy/settings', methods=['GET', 'PUT'])
    @login_required
    def api_deploy_settings():
        if request.method == 'PUT':
            # the report URL goes into every job a deploy writes, and the alert channels hold tokens
            stale = password_stale()
            if stale:
                return stale
            s = alerts.save_settings(conn(), json_body(), actor())
            core.audit(conn(), actor(), 'deploy.settings', 'ok', None, {})
            return jsonify(s)
        return jsonify(alerts.settings(conn()))

    @web.post('/api/deploy/settings/test')
    @login_required
    @limiter.limit('10 per minute')
    def api_deploy_settings_test():
        core.audit(conn(), actor(), 'deploy.settings.test', 'info', None, {})
        return jsonify(sent=alerts.send(alerts.get_setting(conn(), 'alerts'), 'Test alert',
                                        f'Sent by {current_user.username} from the Deploy tab.', 'ok',
                                        {'state': 'test', 'kind': 'test', 'key': 'storageforge-test'}, branding.name(conn())))     # PagerDuty: triggered, then resolved under this key

    @web.route('/api/remote/nodes', methods=['GET', 'POST'])
    @login_required
    def api_remote_nodes():
        if request.method == 'GET':
            return jsonify(remotes.overview(conn()))
        stale = password_stale()         # its script runs as root on the node, and holds a key
        if stale:
            return stale
        body = json_body()
        return jsonify(remotes.add(db, conn(), body.get('name'), body.get('endpoint'), actor()))

    @web.post('/api/remote/nodes/<int:node_id>/adopt')
    @login_required
    def api_remote_adopt(node_id):
        stale = password_stale()
        if stale:
            return stale
        try:
            return jsonify(remotes.adopt(db, conn(), node_id, actor(), lambda addr: core.enqueue(addr, actor())))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.delete('/api/remote/nodes/<int:node_id>')
    @login_required
    def api_remote_revoke(node_id):
        stale = password_stale()
        if stale:
            return stale
        try:
            return jsonify(remotes.revoke(db, conn(), node_id, actor()))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.post('/api/jobs/report')
    @limiter.limit('120 per minute')
    def api_jobs_report():
        auth = request.headers.get('Authorization', '')
        token = auth[7:].strip() if auth.startswith('Bearer ') else ''
        jid = jobs.job_for_token(conn(), token)
        if not jid:
            return jsonify(error='unknown job token'), 401
        body = json_body()
        if body.get('job') != jid:
            return jsonify(error='this token belongs to another job'), 403
        new = jobs.ingest(conn(), body, f'report:{request.remote_addr}'[:60])   # where it came from, for the record
        pqtls.record_host(conn(), conn().scalar('SELECT runner_host FROM jobs WHERE job_id = :j', {'j': jid}), tls_seen(), 'jobs')
        if new:
            core.alerts_wake.set()
        return jsonify(ok=True, new=new)

    @web.post('/api/jobs/state')
    @limiter.limit('120 per minute')
    def api_jobs_state():
        auth = request.headers.get('Authorization', '')
        jid = jobs.job_for_token(conn(), auth[7:].strip() if auth.startswith('Bearer ') else '')
        if not jid:
            return jsonify(error='unknown job token'), 401
        body = json_body()
        if body.get('job') != jid:
            return jsonify(error='this token belongs to another job'), 403
        jobs.ingest_state(conn(), body)
        return jsonify(ok=True)

    routes_scheduler.register(web, ctx)
    routes_filesindex.register(web, ctx)     # SF Files reads the index: read-only, a scoped bearer token (filesindex.py)

    @web.get('/api/hostconfigs')
    @login_required
    def api_hostconfigs():
        host = request.args.get('host') or None
        missing = []
        if not host:
            have = {v[0] for v in conn().all('SELECT DISTINCT lower(hostname) FROM host_configs')}
            missing = [n for (n,) in conn().all('SELECT hostname FROM hosts ORDER BY lower(hostname)') if n.lower() not in have]
        return jsonify(versions=hostconfig.versions(conn(), host), not_captured=missing, keep=hostconfig.KEEP)

    @web.get('/api/hostconfigs/script')
    @login_required
    def api_hostconfig_script():
        host, cid = request.args.get('host', ''), arg_num('id', 0, 0, 2**53)
        v = hostconfig.get(conn(), cid) if cid else hostconfig.for_rebuild(conn(), host)
        if not v:
            return jsonify(error=f'nothing captured for {host}: scan it first'), 404
        core.audit(conn(), actor(), 'hostconfig.script', 'ok', v['host'], {'version': v['config_id']})
        return download(site.stamp(conn(), reinstall.script(v, conn())).encode('utf-8', 'surrogateescape'), f'reinstall-{moves.host_slug(v["host"])}.sh')

    @web.get('/api/hostconfigs/packages')
    @login_required
    def api_hostconfig_packages():
        host, against = request.args.get('host', ''), request.args.get('against') or None
        try:
            pk = pkglist.for_host(conn(), host)
            other = pkglist.for_host(conn(), against) if against else None
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        if not pk or (against and not other):
            return jsonify(error=f'{against if pk else host} has no package list: scan it again'), 404
        return jsonify(pkglist.compare(pk, other) | {'a': pk['host'], 'b': other['host']} if other else pk)

    @web.get('/api/hostconfigs/packages/script')
    @login_required
    def api_hostconfig_packages_script():
        host = request.args.get('host', '')
        try:
            text = pkglist.script_for(conn(), host)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        core.audit(conn(), actor(), 'hostconfig.packages', 'ok', host, {})
        return download(site.stamp(conn(), text).encode('utf-8', 'surrogateescape'), f'packages-{moves.host_slug(host)}.sh')

    @web.get('/api/hostconfigs/bundle')
    @login_required
    def api_hostconfig_bundle():
        host, cid = request.args.get('host') or None, arg_num('id', 0, 0, 2**53)
        try:
            data = hostconfig.bundle(conn(), [host] if host else None, cid or None)
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        core.audit(conn(), actor(), 'hostconfig.export', 'ok', host, {'version': cid or None, 'bytes': len(data)})
        name = f'hostconfig-{moves.host_slug(host)}.tar.gz' if host else 'hostconfigs.tar.gz'
        return Response(data, mimetype='application/gzip', headers={'Content-Disposition': f'attachment; filename="{name}"'})

    @web.get('/api/hostconfigs/<int:config_id>')
    @login_required
    def api_hostconfig(config_id):
        v = hostconfig.get(conn(), config_id)
        if not v:
            return jsonify(error='no such version'), 404
        body = v['body']
        against = arg_num('against', 0, 0, 2**53)
        if against:
            old = hostconfig.get(conn(), against)
            if not old or old['host'] != v['host']:
                return jsonify(error='no such version for this host'), 404
            prev = against
        else:
            prev = conn().scalar('SELECT max(config_id) FROM host_configs WHERE hostname = :h AND config_id < :i', {'h': v['host'], 'i': config_id})
            old = hostconfig.get(conn(), prev) if prev else None
        return jsonify(config_id=config_id, host=v['host'], captured_at=v['captured_at'], summary=hostconfig.summary(body),
                       mounts=body.get('mounts') or [], datasets=body.get('datasets') or [], crypt=body.get('crypt') or [],
                       files=sorted(body.get('files') or {}), unreadable=body.get('unreadable') or [],
                       exports=body.get('exports') or [], links=body.get('links') or [], accounts=body.get('accounts') or {},
                       previous=prev, changes=hostconfig.diff(old['body'], body) if old else [])

    @web.get('/api/backups')
    @login_required
    def api_backups():
        from . import backup
        last = conn().all("""SELECT action, outcome, ts_us, detail_json FROM audit_log WHERE actor = 'system' AND action = 'backup.create'
                               ORDER BY audit_id DESC LIMIT 1""")
        copied = conn().all("""SELECT outcome, ts_us, detail_json FROM audit_log WHERE action = 'backup.copy' ORDER BY audit_id DESC LIMIT 1""")
        return jsonify(backups=backup.listing() if backup.supported(db) else [], hour=BACKUP_HOUR, keep=BACKUP_KEEP,
                       full_keep=BACKUP_FULL, external=not backup.supported(db), dialect=db.dialect,
                       target=alerts.get_setting(conn(), 'backup.target'),
                       nightly={'outcome': last[0][1], 'at': last[0][2] // 1000000} if last else None,
                       copy={'outcome': copied[0][0], 'at': copied[0][1] // 1000000, 'detail': json.loads(copied[0][2] or '{}')} if copied else None)

    @web.put('/api/backups/target')
    @login_required
    @password_confirmed
    def api_backup_target():
        from . import backup
        if not backup.supported(db):
            return jsonify(error='pg_dump is not installed on the controller: install postgresql-client or copy pg_dump archives off-host externally'), 400
        body = json_body()
        host, path = str(body.get('host') or '').strip(), str(body.get('path') or '').strip()
        if bool(host) != bool(path):
            raise ValueError('give both a host and a folder, or neither to stop copying')
        if path and not re.fullmatch(r'/[A-Za-z0-9._/-]{1,200}', path):
            raise ValueError('the folder must be an absolute path of letters, digits and . _ - /')
        alerts.set_setting(conn(), 'backup.target', {'host': host, 'path': path} if host else None, actor())
        core.audit(conn(), actor(), 'backup.target', 'ok', host or None, {'path': path})
        return jsonify(target={'host': host, 'path': path} if host else None)

    @web.post('/api/backups')
    @login_required
    @limiter.limit('6 per hour', key_func=lambda: f'backup:{current_user.get_id()}')
    def api_backup_now():
        from . import backup
        if not backup.supported(db):
            return jsonify(error='pg_dump is not installed on the controller: install postgresql-client to back up PostgreSQL'), 400
        kind = 'full' if (json_body().get('kind') == 'full') else 'essentials'
        try:
            res = backup.create(db, kind, keep=BACKUP_KEEP if kind == 'essentials' else max(BACKUP_FULL, 2))
        except (backup.BackupError, OSError) as exc:     # pg_dump refused, or the disk is full: say so, the request must get an answer
            core.audit(conn(), actor(), 'backup.create', 'failed', None, {'error': str(exc)[:300]})
            return jsonify(error=f'the backup failed: {exc}'), 500
        core.audit(conn(), actor(), 'backup.create', 'ok', None, {'path': res['path'], 'bytes': res['bytes']})
        if kind == 'essentials':
            res['copy_error'] = core.copy_off(conn(), res['path'], actor())
        return jsonify(res)

    folder_cache: dict = {}
    folder_lock = threading.Lock()

    folder_last: collections.OrderedDict = collections.OrderedDict()   # key without its scan id → (scan id, the last result, made during a scan?)
    folder_building: dict = {}                # key → the one build of it under way: others wait for it instead of building it again
    folder_slots = threading.BoundedSemaphore(FOLDER_PARALLEL)
    in_build = threading.local()              # set on a build's thread: an analysis it needs (the file map's twin folders) is made right there,
                                              # on the slot it holds; a thread of its own would wait for a slot the builds holding them never give up

    def keep_last(base: tuple, latest, result, mid_scan: bool):         # under folder_lock
        folder_last[base] = (latest, result, mid_scan)
        folder_last.move_to_end(base)
        while len(folder_last) > 64:
            folder_last.popitem(last=False)

    def stale(last: tuple) -> dict:
        """The last result made, while a newer one is built: marked, and with the scan it is of."""
        return {**last[1], 'stale': True, 'as_of_scan': last[0]}

    def folder_result(key: tuple, compute):
        """Folder analysis is slow on big indexes: kept until the index changes. A scan adds its scan id when it starts
        and its files as it goes, so nothing is kept while one runs; it would hold half of it under the new id.

        Under load (found by tests/stress/hammer.py): eight people opening the file map at once built it eight times over, each with its own
        copy in memory, and twenty hosts' maps all at once; at two million files the server reached 6 GiB and every request ran past 30 s.
        Now one build per key at a time, off the request, at most FOLDER_PARALLEL of them; whoever asks waits up to FOLDER_WAIT seconds for its
        result, and is otherwise told to come back (503, Retry-After), which the page does by itself, and by then it is in the cache.

        Scans landing under load (hammer.py --writer): each moved the scan id and emptied this cache, and while one ran nothing was kept, so with a
        scan every 10 s the analyses never settled and gave up at 64 clients. Now the last result made is answered at once, marked stale with
        the scan it is of, while one build of the new one runs; and while a scan runs, the last result stands and nothing is built, until the
        scan is done. Only an analysis never made before waits."""
        latest, running = conn().all("SELECT max(scan_id), count(CASE WHEN status = 'running' THEN 1 END) FROM scans")[0]
        base, key = key, (*key, latest)
        with folder_lock:
            hit = folder_cache.get(key)
            last = folder_last.get(base)
        if hit is not None:
            return hit
        if last is not None and last[0] == latest and not running and not last[2]:
            return last[1]                    # made for this index with no scan running (GM-25: one made mid-scan is never served as current)
        if last is not None and running:
            return stale(last)
        if getattr(in_build, 'on', False):
            result = compute()
            with folder_lock:
                if not running:
                    remember(folder_cache, key, result, latest)
                keep_last(base, latest, result, bool(running))
            return result
        with folder_lock:
            hit = folder_cache.get(key)
            if hit is not None:
                return hit
            build = folder_building.get(key)
            mine = build is None
            if mine and len(folder_building) >= FOLDER_PENDING:
                if last is not None:
                    return stale(last)
                raise Busy('many folder analyses are waiting to be built: this one is asked for again in a moment', FOLDER_RETRY)
            if mine:
                build = folder_building[key] = SimpleNamespace(done=threading.Event(), result=None, error=None)
        if mine:                              # built off the request, so a request never waits longer than FOLDER_WAIT for it
            def run():
                in_build.on = True
                with web.app_context():
                    try:
                        with folder_slots:
                            build.result = compute()
                        with folder_lock:
                            if not running:
                                remember(folder_cache, key, build.result, latest)
                            keep_last(base, latest, build.result, bool(running))
                    except BaseException as exc:      # handed to whoever waits for it, and logged if nobody does
                        build.error = exc
                        if isinstance(exc, folderwork.OutOfMemory):
                            if exc.details.get('since', 0) >= time.time() - 5:     # said once when it happens, not for each request it refuses
                                errlog.say(str(exc))
                        elif not isinstance(exc, (ValueError, LookupError)):
                            errlog.trace()
                    finally:
                        with folder_lock:
                            folder_building.pop(key, None)
                        build.done.set()
            threading.Thread(target=run, name='folder-build', daemon=True).start()
        if not build.done.wait(FOLDER_WAIT if core.folder_worker is not None else FOLDER_WAIT_HERE):
            if last is not None:
                return stale(last)
            raise Busy('the folder analysis is still being built for this index: it is asked for again in a moment', FOLDER_RETRY)
        if build.error is not None:
            raise build.error
        return build.result

    def analysis(kind: str, args: tuple):
        """A folder analysis, by serve()'s worker process when there is one, else here."""
        if core.folder_worker is not None:
            return core.folder_worker.run(db.url, kind, args)
        return folderwork.compute(db.url, kind, args)

    def kept_dir_index():
        """The folder index when this process holds one and every mount in it is current, else None (a listing then reads the tables).
        Under serve() the index is the worker's, so a listing always reads the tables."""
        if core.folder_worker is not None:
            return None
        kept, marks = folderwork._kept.get(db.url, {}), folders.mount_marks(conn())
        if any(kept.get(m, (None,))[0] != k for m, k in marks.items()):
            return None
        return {m: kept[m][1] for m in marks if kept[m][1] is not None}

    @web.get('/api/folders/cold')
    @login_required
    def api_folders_cold():
        host = request.args.get('host') or None
        years = arg_num('years', 2.0, 0.1, 100.0, float)
        min_size = parse_size(request.args.get('min_size') or '1GiB')
        return jsonify(folder_result(('cold', host, years, min_size),
                                     lambda: analysis('cold', (host, years, min_size))))

    @web.get('/api/folders/duplicates')
    @login_required
    def api_folder_dupes():
        host = request.args.get('host') or None
        min_files = arg_num('min_files', 3, 1, 1_000_000)
        min_size = parse_size(request.args.get('min_size') or '1MiB')
        if host is None and (min_files, min_size) == (3, parse_size('1MiB')):
            return jsonify(fleet_twins())     # the same comparison, kept under the same key: made once, and remembered for the suggestions
        return jsonify(folder_result(('dupes', host, min_files, min_size, jobs_mark()),
                                     lambda: analysis('dupes', (host, min_files, min_size, False))))

    def jobs_mark():
        """Jobs change without a scan: deploying or removing one has to show now, in the file map's lines and in what a sync keeps."""
        return tuple(conn().all('SELECT count(*), max(deployed_at), max(removed_at) FROM jobs')[0])

    def fleet_twins():
        """The fleet's duplicate folders at the defaults: what the pairs across hosts and their suggestions are made from (copies.py)."""
        size = parse_size('1MiB')

        def compute():                        # each new comparison is kept, small, for the notification: alerts answer from the database
            result = analysis('dupes', (None, 3, size, False))
            copies.remember(conn(), result)
            core.alerts_wake.set()
            return result
        return folder_result(('dupes', None, 3, size, jobs_mark()), compute)
    ctx.fleet_twins = fleet_twins
    routes_copies.register(web, ctx)

    def filemap_result(host, min_size, system, with_folders):
        def compute():                        # its twin folders are made with it, by the same worker, from the same folder index
            return analysis('filemap', (host, min_size, system, with_folders))
        return folder_result(('filemap', host, min_size, system, with_folders, json.dumps(folders.ignore_lists(conn()), sort_keys=True), jobs_mark()), compute)

    @web.get('/api/filemap')
    @login_required
    def api_filemap():
        return jsonify(filemap_result(request.args.get('host') or None, parse_size(request.args.get('min_size') or '1MiB'),
                                      bool(request.args.get('system')), bool(request.args.get('folders'))))

    def warm_filemap():
        """The file map as the page first asks for it, so nobody waits for the folder comparison after a scan."""
        with web.app_context():
            if not conn().scalar("SELECT count(*) FROM scans WHERE status = 'running'"):   # the last one to finish wakes this again
                try:
                    filemap_result(None, parse_size('1MiB'), False, True)
                    fleet_twins()             # and the pairs across hosts, from the same folder index: what the suggestions are made from
                except (Busy, folderwork.OutOfMemory):    # still building, off this thread; or refused for now, and said once already
                    pass
            else:                             # the mounts no scan is touching: a page opened meanwhile builds only the rest
                try:
                    analysis('index', ())
                except folderwork.OutOfMemory:
                    pass
    web.warm_filemap = warm_filemap

    @web.route('/api/files/ignore', methods=['GET', 'PUT'])
    @login_required
    def api_files_ignore():
        if request.method == 'PUT':
            body = json_body()
            paths, host = body.get('paths'), str(body.get('host') or '')
            if not isinstance(paths, list) or not all(isinstance(x, str) and '\n' not in x for x in paths) or len(paths) > 2000:
                return jsonify(error='paths must be a list of paths or path fragments'), 400
            folders.save_ignore(conn(), host, paths, actor())
            core.audit(conn(), actor(), 'files.ignore', 'ok', host or None, {'paths': len(paths)})
            scan_designs.clear()              # broken links are left out when a design is read from the scan
            names = [host] if host and scanned(host) else [r[0] for r in conn().all('SELECT hostname FROM hosts')]

            def rebuild():                    # a graph per host: too long to hold a request and a web thread
                c = db.connect()
                try:
                    for name in names:
                        graph.rebuild_host(db, c, name)
                except Exception:
                    errlog.trace()
                finally:
                    c.close()
            threading.Thread(target=rebuild, name='ignore-rebuild', daemon=True).start()
        return jsonify(ignore=folders.ignore_lists(conn()), builtin_dirs=[*folders.NOISE_DIRS, *filemap.APP_DIRS], builtin_names=sorted(folders.NOISE_NAMES))

    def scanned(host: str) -> bool:
        return bool(conn().scalar('SELECT 1 FROM hosts WHERE hostname = :h', {'h': host}))

    scan_designs = {}                        # host: (scan_mark, the design as JSON), kept until the next scan changes it

    def scan_design(host: str) -> dict:
        mark, kept = blueprint.scan_mark(conn(), host), scan_designs.get(host)
        if kept and kept[0] == mark:         # a fresh copy each time: merge_intent writes into it
            bp = json.loads(kept[1])
            bp['metadata']['generated'] = time.strftime('%Y-%m-%d')
            return bp
        bp = blueprint.from_index(conn(), host)
        scan_designs[host] = (mark, json.dumps(bp))
        return bp

    @web.get('/api/planner/hosts')
    @login_required
    def api_planner_hosts():
        hosts = {r[0]: {'host': r[0], 'scanned': True, 'last_scanned_at': epoch(r[1]), 'saved': False, 'saved_at': None}
                 for r in conn().all('SELECT hostname, last_scanned_at FROM hosts ORDER BY hostname')}
        for name, at in conn().all('SELECT hostname, imported_at FROM host_storage_designs ORDER BY hostname'):
            hosts.setdefault(name, {'host': name, 'scanned': False, 'last_scanned_at': None})
            hosts[name].update(saved=True, saved_at=at)
        for (name,) in conn().all('SELECT hostname FROM host_design_inputs WHERE position = 1 AND body_json IS NULL'):
            h = hosts.setdefault(name, {'host': name, 'scanned': False, 'last_scanned_at': None})
            h.update(planned=True, saved=False, saved_at=None)
        for name, addrs in graph.host_addresses(conn()).items():     # what a client's mount source may name it by (sfnet too)
            if name in hosts:
                hosts[name]['addresses'] = addrs
        return jsonify(hosts=sorted(hosts.values(), key=lambda h: h['host']),
                       example=not alerts.get_setting(conn(), 'planner.hide_example'))

    @web.get('/api/scans/signing')
    @login_required
    def api_scans_signing():
        from . import scansign
        pinned = scansign.pinned_list(conn())             # each with its ML-DSA-87 key, or why it signs with Ed25519 alone
        return jsonify(require=scansign.required(conn()), hosts=scansign.status(conn()), pinned=pinned)

    @web.put('/api/scans/signing')
    @login_required
    @password_confirmed
    def api_scans_signing_set():
        from . import scansign
        need = scansign.parse_switch(json_body().get('require'))
        alerts.set_setting(conn(), scansign.REQUIRE, need, actor())
        core.audit(conn(), actor(), 'scans.require_signed', 'ok', None, {'require': need})
        return jsonify(require=need)

    @web.delete('/api/scans/signing/<path:addr>')
    @login_required
    @password_confirmed
    def api_scans_signing_forget(addr):
        from . import scansign
        host, _, port = addr.rpartition(':') if addr.count(':') == 1 else (addr, '', '22')
        gone = scansign.forget(conn(), host or addr, int(port or 22))
        core.audit(conn(), actor(), 'scans.signing_key.forget', 'ok' if gone else 'failed', host or addr, {'address': addr})
        return jsonify(forgotten=gone)

    @web.put('/api/planner/example')
    @login_required
    def api_planner_example():
        show = bool(json_body().get('show'))
        alerts.set_setting(conn(), 'planner.hide_example', not show, actor())
        core.audit(conn(), actor(), 'planner.example', 'ok', None, {'show': show})
        return jsonify(example=show)

    @web.get('/api/planner/activity')
    @login_required
    def api_planner_activity():
        host = request.args.get('host', '').strip()
        if not host:
            raise ValueError('give host')
        return jsonify(planner_activity(conn(), host))

    def quiet_links(host: str, links) -> list:
        ignore = folders.ignore_lists(conn())
        return [l for l in links or [] if not (l.get('health') == 'crit' and folders.is_ignored(host, l.get('path') or '', ignore))]

    @web.get('/api/planner/design')
    @login_required
    def api_planner_design():
        host, source = request.args.get('host', '').strip(), request.args.get('source') or 'saved'
        if not host:
            raise ValueError('give host')
        saved = graph.stored_blueprint(conn(), host)
        saved_at = conn().scalar('SELECT imported_at FROM host_storage_designs WHERE hostname = :h', {'h': host})
        offsite = moves.host_slug(host) in protection.offsite_hosts(conn())
        if source == 'saved' and saved:
            saved['links'] = quiet_links(host, saved.get('links'))
            saved['protection'] = protection.overlay(conn(), host, saved.get('protection') or [])
            return jsonify(host=host, source='saved', saved_at=saved_at, scanned=scanned(host), offsite=offsite, blueprint=saved, shares_deployed=shares.in_sync(conn(), host))
        if not scanned(host):
            if source == 'saved' and conn().scalar('SELECT 1 FROM host_design_inputs WHERE hostname = :h AND position = 1', {'h': host}):
                bp = {'apiVersion': 'storageforge/v1', 'kind': 'StorageBlueprint',
                      'metadata': {'host': host, 'identifiers': 'UUID'},
                      'devices': [], 'pools': [], 'remotes': [], 'links': [], 'exports': [], 'protection': []}
                return jsonify(host=host, source='planned', saved_at=None, scanned=False, offsite=offsite,
                               blueprint=bp, shares_deployed=False)
            return jsonify(error=f'{host} has no saved design and has not been scanned'), 404
        bp = scan_design(host) if source == 'inventory' else blueprint.merge_intent(scan_design(host), saved)
        bp['links'] = quiet_links(host, bp.get('links'))
        bp['protection'] = protection.overlay(conn(), host, bp['protection'])
        return jsonify(host=host, source='scan', saved_at=saved_at, scanned=True, offsite=offsite, blueprint=bp, shares_deployed=shares.in_sync(conn(), host))

    @web.put('/api/planner/offsite')
    @login_required
    def api_planner_offsite():
        body = json_body()
        host, off = str(body.get('host') or '').strip(), bool(body.get('offsite'))
        if not host:
            raise ValueError('give host')
        protection.set_offsite(conn(), host, off, actor())
        core.audit(conn(), actor(), 'planner.offsite', 'ok', host, {'offsite': off})
        return jsonify(host=host, offsite=off)

    @web.post('/api/planner/changes')
    @login_required
    def api_planner_changes():
        bp = json_body()
        if bp.get('apiVersion') != 'storageforge/v1' or bp.get('kind') != 'StorageBlueprint':
            raise ValueError('expected a storageforge/v1 StorageBlueprint')
        try:
            return jsonify(fromdesign.plan(conn(), bp))
        except LookupError as exc:           # not scanned: there is nothing to compare the design with
            return jsonify(error=str(exc)), 409

    @web.put('/api/planner/design')
    @login_required
    def api_planner_save():
        bp = json_body()
        if bp.get('apiVersion') != 'storageforge/v1' or bp.get('kind') != 'StorageBlueprint':
            raise ValueError('expected a storageforge/v1 StorageBlueprint')
        if bp.get('protection'):             # a design as loaded carries job names, which hold arrows: never part of a save
            bp['protection'] = protection.as_typed(bp['protection'])
        blueprint.check_text(bp)             # it ends up in build, share and change scripts, and in every view
        host = str((bp.get('metadata') or {}).get('host') or '').strip()
        if not host or len(host) > 253 or any(c.isspace() for c in host):
            raise ValueError('metadata.host must be a hostname')
        if 'layout' not in bp:       # the planner page does not carry the topology layout: keep the saved one
            kept = (graph.stored_blueprint(conn(), host) or {}).get('layout')
            if kept:
                bp['layout'] = kept
        # old shares queued for removal from the host's own config change only through /api/shares/old: a page that loaded the
        # design before one was queued must not drop it, nor bring back one a deploy has done
        bp.pop('share_removals', None)
        queued_rm = (graph.stored_blueprint(conn(), host) or {}).get('share_removals')
        if queued_rm:
            bp['share_removals'] = queued_rm
        graph.store_blueprint(conn(), bp)
        rebuilt = None
        if scanned(host):            # overlay the design on the scanned graph right away
            rebuilt = dict(zip(('nodes', 'edges'), graph.rebuild_host(db, conn(), host)))
        else:                        # a planned host: the design is the whole graph
            from .payloads import node_from_blueprint
            nodes, edges = graph.build(node_from_blueprint(bp))
            graph.save(db, conn(), host, nodes, edges)
            rebuilt = {'nodes': len(nodes), 'edges': len(edges)}
        core.audit(conn(), actor(), 'planner.save', 'ok', host,
                   {'devices': len(bp.get('devices') or []), 'pools': len(bp.get('pools') or []),
                    'protection': len(bp.get('protection') or []), 'graph': rebuilt})
        return jsonify(host=host, saved_at=int(time.time()), graph=rebuilt)

    return web


def planner_activity(c, host: str) -> dict:
    """What the rest of StorageForge holds for one host, for the planner's overview: staged changes, data moves,
    designed shares, deployed jobs, drift and unreadable folders."""
    same_host = fsmap.same_host
    staged = []
    for p in changes.list_plans(c):
        mine = [t for t in changes.get_plan(c, p['id']).get('tasks') or [] if same_host(t['host'], host)]
        if mine:
            staged.append({'id': p['id'], 'name': p['name'], 'tasks': len(mine),
                           'types': sorted({changes.TYPES.get(t['type'], {}).get('label', t['type']) for t in mine})})
    moving = []
    for p in moves.list_plans(c):
        steps = moves.get_plan(c, p['id']).get('steps') or []
        mine = [s for s in steps if same_host(s['src']['host'], host) or same_host(s['dst']['host'], host)]
        if mine:
            moving.append({'id': p['id'], 'name': p['name'], 'steps': len(mine)})
    try:
        sh = shares.check(c, host)
        designed = {'exports': len(sh['exports']), 'crit': sh['crit'], 'warn': sh['warn']}
    except LookupError:
        designed = None
    running = [{'id': j['id'], 'name': j['name'], 'method': j['method'], 'state': j['state'], 'src': j['src'], 'dst': j['dst']}
               for j in jobs.overview(c) if same_host(j['runner'] or '', host) or same_host(j['source'] or '', host)
               or any(same_host(p['host'], host) for p in j.get('places') or [])]
    acc = next(iter(access.status(c, host, limit=0)), None)
    return {'host': host, 'changes': staged, 'moves': moving, 'shares': designed, 'jobs': running,
            'deployed': [{'kind': d['kind'], 'ref': d['ref'], 'at': d['at']} for d in deploy.deployed(c) if same_host(d['host'], host)],
            'drift': [x for x in alerts.drift(c) if same_host(x['host'], host)],
            'unreadable': acc['denied_total'] if acc else None, 'access': acc['access'] if acc else None}


def start_loops(core: App, web, scan_interval: int | None, rotation: tuple) -> None:
    """Every periodic loop of the controller, started here and only from serve(): a test's App starts none (tests/test_app_timers.py).
    rotation: the session secret and the audit call the key rotation takes (rotate_keys.run)."""
    from . import netconsole          # kernel messages over UDP, when STORAGEFORGE_NETCONSOLE_LISTEN says where: a socket and a thread of its own

    def reap_consoles():
        from . import console
        console.reap()
    wake = core.alerts_wake.set
    loops = {
        'scheduler': lambda: core._schedule(scan_interval),
        'nightly': core._nightly,
        'alerts': core._alerts,
        'security': core._security,
        'release-check': lambda: selfupdate.run(wake=wake),
        'agent-ingest': lambda: agentingest.run(core.db, wake),
        'netconsole': lambda: netconsole.run(core.db, wake),
        'key-rotation': lambda: rotate_keys.run(core.db, web, *rotation),      # serve() ran the first look before this
        'filemap-warm': lambda: _repeat(web.warm_filemap, _waiter(core.scan_done)),
        'console-reaper': lambda: _repeat(reap_consoles, lambda: time.sleep(30), first=lambda: time.sleep(30)),
    }
    for name, loop in loops.items():
        threading.Thread(target=loop, name=name, daemon=True).start()


def trust_at_start(host: str) -> tuple[identity.Trusted, str]:
    """Who identity headers are believed from, read once, before anything else starts: (the trusted set with the proxy's secret, the
    Unix socket's path or ''). SystemExit when loopback would be believed without the secret (identity.check_start); the loud warning
    when no proxy can sign anyone in."""
    proxy_host = os.environ.get('STORAGEFORGE_PROXY_HOST', '')
    hops = int(os.environ.get('STORAGEFORGE_PROXY_HOPS', '0'))
    socket_path = prepare_socket(host[len('unix:'):]) if host.startswith('unix:') else ''
    try:
        trusted = identity.from_env(proxy_host)          # the secret file is read here, once
        from .vault import resolve_ips
        proxy_addresses = {ip.compressed for ip in resolve_ips(proxy_host, timeout=2.0)} if proxy_host and hops else set()
        signin = (authelia.folder() / 'configuration.yml').exists() or bool(proxy_host)
        for why in identity.check_start(trusted, proxy_addresses, via_socket=bool(socket_path), signin=signin, named=bool(proxy_host and hops)):
            print(f'warning: {why}', file=sys.stderr)
    except identity.IdentityError as exc:
        raise SystemExit(str(exc)) from None
    return trusted, socket_path


def serve(db: Database, host: str, port: int, scan_interval: int | None, parallel: int = 4):
    from waitress import serve as waitress_serve
    trusted, socket_path = trust_at_start(host)
    server_lock = reset.hold_server_lock(db)     # noqa: F841  a reset refuses while this is held; freed when the process ends
    conn = db.connect()
    try:
        site.ensure(conn)
        where = authelia.folder()
        if not (where / 'configuration.yml').exists():
            print('warning: the sign-in service has no configuration yet: storageforge-index authelia init --domain <name>', file=sys.stderr)
        elif not authelia.list_users(where):
            print('warning: nobody can sign in yet; add a person with: storageforge-index authelia user add <name> --role admin', file=sys.stderr)
        if why := pqpolicy.start_warning(conn):
            print(f'warning: {why}', file=sys.stderr)
    finally:
        conn.close()
    secure = os.environ.get('STORAGEFORGE_COOKIE_SECURE', '0').lower() in ('1', 'true', 'yes')
    hops = int(os.environ.get('STORAGEFORGE_PROXY_HOPS', '0'))
    # The key enclave, where the server is asked to run it (STORAGEFORGE_ENCLAVE=vm): before anything opens the vault. A server
    # asked for the enclave does not start without it.
    from . import enclave_start, enclave_vm
    holder: list = []

    def enclave_event(kind, detail):
        errlog.say(f'key enclave {kind}: {json.dumps(detail, default=str)}')
        if kind == 'up' and detail.get('restarts'):
            enclave_start.after_restart(db, detail['address'])
        if holder:                      # in the audit log too, once there is an App to write it
            c = db.connect()
            try:
                holder[0].audit(c, 'system', f'enclave.{kind}', 'ok' if kind == 'up' else 'failed', None, detail)
            except Exception:
                errlog.trace()
            finally:
                c.close()
    try:
        enclave_supervisor = enclave_vm.from_env(enclave_event)     # noqa: F841  kept for the life of the process
    except enclave_vm.EnclaveVMError as exc:
        raise SystemExit(f'The key enclave could not be started, and STORAGEFORGE_ENCLAVE=vm asks for it: {exc}') from None
    try:        # the starter, in place: the secret goes to the enclave and leaves this process's environment (enclave_start.py)
        if enclave_start.at_server_start(db) == 'locked':
            errlog.say('key enclave: locked, and this server was given no vault secret: the starter or a person unlocks it')
    except VaultError as exc:
        errlog.say(f'key enclave: not unlocked at start: {exc}')
    pqpolicy.bind(db)      # every ssh this process starts takes its key exchange from the policy in this database
    web_core = App(db, scan_interval, parallel, timers=True)
    holder.append(web_core)
    session_master = session_secret_from_env()
    proxy_host = os.environ.get('STORAGEFORGE_PROXY_HOST', '')
    tls_headers = os.environ.get('STORAGEFORGE_PROXY_TLS_HEADERS', '0').lower() in ('1', 'true', 'yes')
    if tls_headers and not (proxy_host and hops == 1):
        print('warning: STORAGEFORGE_PROXY_TLS_HEADERS takes STORAGEFORGE_PROXY_HOST and STORAGEFORGE_PROXY_HOPS=1: '
              'the TLS group of each session and host report shows as not known', file=sys.stderr)
    web = create_app(web_core, session_master, secure, hops, proxy_host, tls_headers, trusted=trusted)
    breakglass_listener(web_core)
    # the sign-in service's confirmation codes, mailed here on the compose network (STORAGEFORGE_CODECATCH=1): before the health check
    # passes, as the sign-in service starts after it (it does not check its mail server when it starts: were this down, codes would not
    # arrive, and Setup says so, but sign-in still works)
    code_receiver = codecatch.start()      # noqa: F841  kept for the life of the process
    # keys that rotate by themselves (rotate_keys.py): the session-signing key, and the vault key by rewrapping
    rotate_audit = lambda c, action, outcome, detail: web_core.audit(c, 'system', action, outcome, None, detail)          # noqa: E731
    try:
        rotate_keys.tick(db, web, session_master, rotate_audit)
    except Exception:
        errlog.trace()
    start_loops(web_core, web, scan_interval, (session_master, rotate_audit))
    # 8 for the app, and room for the open consoles, each of which holds a thread while it waits for output. Waitress takes 100 connections
    # by default and keeps an idle one 120 s, so the 101st browser tab waited, unanswered, for someone else to leave (tests/stress/hammer.py at
    # 128 clients): 500, and an idle connection closed after 30 s, which a browser reopens without anyone seeing
    tuning = dict(threads=14, connection_limit=500, channel_timeout=30, ident='StorageForge', _quiet=True)
    if socket_path:
        print(f'StorageForge {__version__} listening on unix:{socket_path}', file=sys.stderr, flush=True)
        waitress_serve(on_socket(web), unix_socket=socket_path, unix_socket_perms='660', **tuning)
        return
    print(f'StorageForge {__version__} listening on http://{host}:{port}', file=sys.stderr, flush=True)
    waitress_serve(web, host=host, port=port, **tuning)


def prepare_socket(path: str) -> str:
    """serve --listen unix:PATH: the socket is 0660, so this account and the folder's group open it, and nobody else. The folder must
    be this account's and closed to others (0750 or tighter; setgid to the proxy's group is how the proxy gets in), or it refuses: a
    folder anyone can write in lets anyone put their own socket there first."""
    sock = Path(path)
    if not sock.is_absolute():
        raise SystemExit(f'--listen unix:{path}: give an absolute path')
    try:
        st = sock.parent.stat()
    except OSError:
        raise SystemExit(f'--listen unix:{path}: the folder {sock.parent} is not there. Make it: '
                         f'install -d -m 2750 -o $(id -un) -g <the proxy\'s group, such as www-data> {sock.parent}') from None
    if st.st_uid != os.geteuid() or st.st_mode & 0o027:
        raise SystemExit(f'--listen unix:{path}: {sock.parent} must be this account\'s and closed to others (mode 2750 or tighter, '
                         f'now {st.st_mode & 0o7777:04o}, owner uid {st.st_uid})')
    if sock.is_socket():
        sock.unlink()              # left by the last process
    elif sock.exists():
        raise SystemExit(f'--listen unix:{path} is there and is not a socket')
    return str(sock)


def on_socket(app):
    """Every request on serve's Unix socket comes from whoever could open it: the proxy (identity.VIA_SOCKET)."""
    def marked(environ, start_response):
        environ[identity.VIA_SOCKET] = True
        return app(environ, start_response)
    return marked


def breakglass_listener(web_core: App, path: str | None = None):
    """The break-glass copy of the web UI on a Unix socket (breakglass.py), in a thread of its own, when STORAGEFORGE_BREAKGLASS_SOCKET
    names one (the compose stack does) or path is given. Never TCP: nothing on a network can reach it. Its socket is 0600, this
    process's own; its session secret is new at each start. Returns the server, or None."""
    from waitress import create_server
    path = path or os.environ.get('STORAGEFORGE_BREAKGLASS_SOCKET', '')
    if not path:
        return None
    sock = Path(path)
    if not sock.parent.is_dir():
        errlog.say(f'break-glass: {sock.parent} is not there: no break-glass listener')
        return None
    if sock.is_socket():
        sock.unlink()              # left by the last process: nothing else serves it
    elif sock.exists():
        errlog.say(f'break-glass: {sock} is there and is not a socket: no break-glass listener')
        return None
    web = create_app(web_core, secrets.token_urlsafe(48), secure_cookies=False, breakglass_mode=True)
    inner = web.wsgi_app

    def marked(environ, start_response):
        environ[breakglass.ENV] = True
        return inner(environ, start_response)
    web.wsgi_app = marked
    server = create_server(web, unix_socket=str(sock), unix_socket_perms='600', threads=4, connection_limit=20, channel_timeout=30,
                           ident='')
    threading.Thread(target=server.run, name='breakglass', daemon=True).start()
    errlog.say(f'break-glass: the web UI for a one-time code is on {sock} (a Unix socket, no network)')
    return server
