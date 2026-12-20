"""Retire a host: it leaves search, the graph and its history, and the scheduler, and its security readings, ban history,
waivers, retention policies, settings, counters and caches go with it (HOST_TABLES, HOST_SETTINGS, SLUG_SETTINGS), and it leaves every
group (map) design unless its design is kept. The audit log keeps what
happened to it, and deploy history, alerts, notification and playbook history, secret deliveries and what an operator wrote for
it stay (KEPT). Its SSH key exchange exception and probe rows go too (SUBJECT_TABLES), and what the exception was is in the result. A remote node's tunnel is cut with it. Refused while anything is deployed there or a scan is running: remove those first."""
from __future__ import annotations

import json

from . import hostid, remotes
from .db import Conn, loads


# What a host owns and retire removes: (table, the column naming the host, the key its count goes under in what retire returns).
# A waiver or a retention policy for every host has '*' there and stays. tests/test_audit_fixes.py reads the schema and fails
# when a table with a host column is neither here nor in KEPT, nor tied to the hosts row by a cascading foreign key.
HOST_TABLES = (
    ('deploy_access', 'host', None),
    ('preupdate_policies', 'host', None),               # its pre-update snapshot policy: nothing is left to set up
    ('graph_nodes', 'host', 'graph_nodes'),
    ('graph_snapshots', 'host', None),                  # the host leaves the map's history too
    ('clamav_detections', 'host', 'clamav'),
    ('clamav_runs', 'host', None),
    ('security_events', 'host', None),
    ('security_measurements', 'host', None),
    ('security_readings', 'host', None),
    ('security_canaries', 'host', None),
    ('security_quarantine', 'host', None),
    ('security_ban_history', 'host', None),
    ('security_retention_holds', 'host', None),
    ('security_retention_policies', 'host', 'retention_policies'),
    ('security_waivers', 'host', 'waivers'),
    ('security_timelock_queue', 'host', None),
    ('host_log_lines', 'host', 'log_lines'),
    ('host_log_status', 'host', None),
    ('scan_jobs', 'host', 'scan_jobs'),
    # counters and caches of the host, removed with it by the owner's decision of 2026-12-02
    ('host_log_counts', 'host', None),
    ('host_log_kinds', 'host', None),
    ('log_rule_hits', 'host', None),
    ('traffic_samples', 'host', None),
    ('scan_signatures', 'host', None),
    ('host_checks', 'host', None),
    ('toolbox_status', 'host', None),
    ('host_tls', 'host', None),                         # the key exchange its last report came with (pqtls.py)
    ('pq_allowances', 'host', None),                    # what its installed scripts allowed of classical key exchange (pqallow.py)
    ('pq_legacy', 'host', None),                        # what an earlier version installed there before the key exchange policy (pqallow.py)
    ('secret_installs', 'host', None),
    ('access_counters', 'host', None),                  # its StorageForge network rule counters (accessrules.py): read again from a new member                  # the proof its wg-peer steps took a preshared key (sfnetwork.py): a new host proves it again
    ('host_design_sections', 'hostname', 'design'),     # unless keep_design
    ('host_locations', 'hostname', None),               # where it stood and its note (datacenter.py): the audit log keeps what was set
    ('lockdown', 'host', None),                         # its lockdown (lockdown.py): exemptions and typed acknowledgements are never a later
                                                        # machine's of the same name; the audit log keeps what was set
    ('sfnet_path_drills', 'host', None),                # what its path drills proved, from either end: a new member is drilled again
    ('sfnet_path_drills', 'peer', None),
)
# Tables that name a machine by (subject_type, subject) rather than a host column: retire removes the host's rows, as netdevice.remove
# removes a device's (pqpolicy.forget_machine). An exception left behind would let a later machine of the same name be reached with
# classical key exchange under a decision nobody made for it. tests/test_wave_fixsshpolicy.py fails on a new such table not listed here.
SUBJECT_TABLES = (
    ('pq_exceptions', 'its ssh-kex exception: what it was (who granted it, when, why) is returned as kex_exception and audited'),
    ('host_kex', 'what its SSH server offered, and what was probed at its SSH address before it was known'),
)
# Settings kept per host: the key is the prefix and the host's name. Most are stored in lowercase, the last two as the name was
# given, so the key is compared without regard to case.
HOST_SETTINGS = ('clamav.host:', 'security.host:', 'security.clock:', 'security.profile:', 'security.persistence:', 'security.aide.last:',
                 'security.autoscan:', 'security.drift.', 'security.identity.')
# Settings keyed by the host's short name (hostid.short: the first label, as snapjobs and backadopt write them), not its full name.
# nas.lan and nas.office share one key, so it goes only when no other host has that short name.
SLUG_SETTINGS = ('snapjobs.probe.', 'backupjobs.probe.', 'backupjobs.look.')
# Tables that name a host and that retire leaves alone, each with why. 'Not decided' marks what is left behind because nobody
# has ruled on it yet, not because it should stay: retiring can't be undone, so each of those moves to HOST_TABLES by a decision.
# The owner ruled on 2026-12-02 that a host's history and what an operator wrote for it stay (_OWNER), and its counters and
# caches go (the block marked in HOST_TABLES).
_HANDLED, _AGENT, _HISTORY, _OWNER = (
    'handled in retire() itself: ', 'not decided: part of the agent, which is kept apart from the rest (roadmap 11.2); ',
    'not decided: history that is left behind; ',
    "kept by the owner's decision of 2026-12-02 (history, audit and what an operator wrote stay): ")
KEPT = {
    'hosts': _HANDLED + 'the row itself, deleted last, and its mounts, scans and files go with it by foreign key',
    'key_bindings': _HANDLED + 'bindings whose pattern is the host name or its SSH address go, one for an IP it only reported stays',
    'deployed': _HANDLED + 'retire is refused while a row names the host',
    'pq_verifiers': _HANDLED + 'its deploy row goes with deploy_access; its agent row stays with the agent, whose host still pins that key',
    'jobs': _HANDLED + 'retire is refused while a job that is not removed runs on the host or reads from it',
    'schedules': _HANDLED + 'retire is refused while a schedule runs on the host',
    'schedule_runs': 'belongs to a schedule and goes with it by foreign key, and retire is refused while the host has a schedule',
    'audit_log': 'kept on purpose: the audit log keeps what happened to the host',
    'deploy_runs': 'kept on purpose: deploy history stays',
    'preupdate_snapshots': 'kept on purpose: which snapshots were taken before its updates is history, as its deploy runs are',
    'design_versions': 'kept on purpose: the versions of a design are its history, and a design can be kept past its host',
    'blueprint_archive_v1': 'kept on purpose: the archive of designs from before they were stored by section, which nothing writes',
    'ssh_certificates': 'kept on purpose: the revocation list is made from the certificates that were issued',
    'log_rules': 'a rule belongs to the operator: its host is a pattern, * by default, and may match other hosts',
    'notification_mutes': 'a mute belongs to the operator: its host is a shell pattern, * by default, and may match other hosts',
    'platform_connections': 'a connection is to a platform, which is not the host: the column says which scanned host it runs on',
    'alerts': _OWNER + 'an open alert is resolved by the next pass, when what raised it is gone; its acknowledgements and notes stay',
    'notification_events': _OWNER + 'what was notified about the host',
    'security_playbook_runs': _OWNER + 'what a playbook did on the host',
    'host_logs': _OWNER + 'logs fetched from the host for a problem a scan found, and the output deploy history shows',
    'task_runs': _OWNER + 'when the host\'s tasks ran',
    'secret_deliveries': _OWNER + 'where a secret was delivered: the record that the machine may still hold it',
    'ssh_ca_hosts': _OWNER + 'the host\'s opt in to SSH certificates, so revocations still reach a machine that trusts the CA',
    'netconsole_sources': _OWNER + 'the address and port the host\'s kernel messages come from',
    'workload_captures': _OWNER + 'the definitions of workloads adopted on the host',
    'toolbox_installs': _OWNER + 'which tools were staged on the host',
    'toolbox_overrides': _OWNER + 'the host\'s Toolbox overrides',
    'toolbox_host_roles': _OWNER + 'the host\'s Toolbox roles and exclusions',
    'host_configs': _HISTORY + 'the versions of the host\'s configuration, kept to rebuild it after a reinstall',
    'agents': _AGENT + 'the pinned key and the manifest counter, which must not start again from 1 if the host comes back',
    'agent_peers': _AGENT + 'the last batch counter taken from the agent, which guards against a replayed batch',
    'agent_deliveries': _AGENT + 'the manifest signed for the host, with its counter',
    'agent_actions': _AGENT + 'what the agent\'s reports caused, revocations among them',
    'agent_console_grants': _AGENT + 'each time a console was turned on for the host, and when it was turned off',
    'agent_records': _AGENT + 'what the agent said and has not been read yet',
    'agent_events': _AGENT + 'the receiver\'s notes, pruned by age',
    'agent_disks': _AGENT + 'disk readings made of what the agent said',
    'agent_file_events': _AGENT + 'file events made of what the agent said',
    'agent_file_reads': _AGENT + 'read counts made of what the agent said, pruned by age',
    'agent_inventory': _AGENT + 'the inventory made of what the agent said',
}


def blockers(conn: Conn, name: str) -> list[str]:
    out = [f'{kind} {ref} is deployed there' for kind, ref in conn.all(
        'SELECT kind, ref FROM deployed WHERE lower(host) = lower(:h)', {'h': name})]
    out += [f'job {j} runs on it or reads from it' for (j,) in conn.all(
        """SELECT name FROM jobs WHERE removed_at IS NULL AND (lower(runner_host) = lower(:h) OR lower(source_host) = lower(:h))""", {'h': name})]
    out += [f'schedule {s} runs on it' for (s,) in conn.all('SELECT name FROM schedules WHERE lower(host) = lower(:h)', {'h': name})]
    if conn.scalar("SELECT 1 FROM scan_jobs WHERE host = :h AND status IN ('queued', 'running')", {'h': name}):
        out.append('a scan of it is queued or running')
    return out


def _leave_group_designs(conn: Conn, name: str) -> int:
    """Take the host out of every map (group) design, as roadmap 10.1 says retire does; its saved versions stay. updated_at is left
    as it was: which design is current for each of the other members goes by it, and taking a member out should not change that."""
    lock = ' FOR UPDATE' if conn.dialect == 'postgres' else ''
    changed = 0
    for design_id, raw in conn.all('SELECT id, graph_json FROM map_designs' + lock):
        doc = loads(raw) or {}
        members = doc.get('hosts') or []
        kept = [m for m in members if not (isinstance(m, dict) and str(m.get('name') or '').lower() == name.lower())]
        if len(kept) != len(members):
            doc['hosts'] = kept
            conn.execute('UPDATE map_designs SET graph_json = :g WHERE id = :i', {'g': json.dumps(doc), 'i': design_id})
            changed += 1
    return changed


def retire(conn: Conn, name: str, keep_design: bool = False) -> dict:
    """Returns what went. LookupError when no such host, ValueError (with the reasons) when something still needs it."""
    rows = conn.all('SELECT host_id, ssh_host FROM hosts WHERE lower(hostname) = lower(:h)', {'h': name})
    if not rows:
        raise LookupError(f'{name} is not an indexed host')
    host_id, ssh_host = rows[0]
    if why := blockers(conn, name):
        raise ValueError(f'{name} is still in use: ' + '; '.join(why))
    out = {}
    with conn.tx():
        if conn.dialect == 'sqlite':       # the search index is not tied to file_records by a foreign key
            conn.execute("""INSERT INTO file_fts (file_fts, rowid, filename)
                            SELECT 'delete', f.file_id, f.filename FROM file_records f JOIN mounts m ON m.mount_id = f.mount_id
                            WHERE m.host_id = :i""", {'i': host_id})
        out['bindings'] = conn.execute("""DELETE FROM key_bindings WHERE pattern_kind = 'host'
                                          AND host_pattern IN (:h, :s)""", {'h': name, 's': ssh_host or name}).rowcount     # not the IP it reports: another host can have that address
        access = conn.all('SELECT state FROM deploy_access WHERE lower(host) = lower(:h)', {'h': name})
        if access and access[0][0] != 'removed':
            out['still_on_host'] = 'its storageforge-deploy account and runner stay on the machine, but nothing here can use them: remove them there'
        for table, column, counted in HOST_TABLES:
            if table == 'host_design_sections' and keep_design:
                continue
            n = conn.execute(f'DELETE FROM {table} WHERE lower({column}) = lower(:h)', {'h': name}).rowcount
            if counted:
                out[counted] = n
        conn.execute("DELETE FROM pq_verifiers WHERE kind = 'deploy' AND lower(host) = lower(:h)", {'h': name})
        for prefix in HOST_SETTINGS:
            conn.execute('DELETE FROM settings WHERE lower(key) = :k', {'k': (prefix + name).lower()})
        slug = hostid.short(name)
        if not any(hostid.short(other) == slug for (other,) in conn.all('SELECT hostname FROM hosts WHERE host_id <> :i', {'i': host_id})):
            for prefix in SLUG_SETTINGS:
                conn.execute('DELETE FROM settings WHERE key = :k', {'k': prefix + slug})
        if not keep_design:
            out['group_designs'] = _leave_group_designs(conn, name)
        from .pqpolicy import forget_machine
        if ex := forget_machine(conn, 'host', name, (ssh_host,)):
            out['kex_exception'] = ex
        node = remotes.retired(conn, ssh_host)
        if node:
            out['remote_node'] = node
        conn.execute('DELETE FROM hosts WHERE host_id = :i', {'i': host_id})
    if node:
        remotes.sync(conn, drop_sessions=True)
    return out
