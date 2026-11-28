"""Backup jobs whose repository key is released at each run (key mode run, design 2026-11-27-backup-tools-design, BK-09).

Such a job keeps no key on its host and has no timer there, so StorageForge starts each of its runs and checks itself: the owner's
exception to rule 16, named as such in the step's check, on the Moves and Jobs pages and in the docs. Backups stop while StorageForge is
down or its vault is locked.

tick, in the controller's 60-second pass, finds the run jobs that are due by their schedule (hourly, daily, weekly or monthly, as systemd
reads those words, or a five-field cron expression; read in UTC, as the scheduler reads schedules) and starts each as a deploy task: a
signed run of `storageforge-job run ID --key-stdin`, whose stdin carries the key and the backend's credentials, released by the vault for
that host and the step kind backup when the run starts (secretstore.stream) and recorded as run-repokey and run, at most once a day.
storageforge-job reads them into variables and gives them to the tool through a pipe or its environment, never a file. A check is started
the same way on the times the job's timer would have had (CHECK_CRON).

- A time that passed while StorageForge was down runs once when it is back, not once per missed time, as a timer with Persistent=true.
- A scheduled start acts as the person who last deployed the job: deploy_runs.actor is schedule:NAME. When that account is gone, disabled
  or no longer holds deploy.apply, the job does not start: a failed run says why, which raises job-failed.
- A secret marked sensitive needs a person's step-up at each release, which a scheduled run has nobody to give: the job does not start
  and a failed run says why, whatever the vault would do (a vault without the enclave asks for no step-up).
- One pass releases at most RELEASES_PER_PASS secrets and the rest start in the next pass, well inside what the key enclave allows
  (60 releases of one secret and 120 of one step kind a minute, 600 an hour in all). The step check warns of a schedule more often than
  every RATE_SECONDS.
- A run that never reached its host (unreachable, not set up, refused before storageforge-job ran) is a failed run too.
- Run now, Check now and Dry run from the Jobs page take the key the same way, released for the person who asked (jobs.action).
"""
from __future__ import annotations

import threading
import time
import uuid

from . import deploy, secretstore

NAMED = {'hourly': '0 * * * *', 'daily': '0 0 * * *', 'weekly': '0 0 * * 1', 'monthly': '0 0 1 * *'}     # as systemd reads them
CHECK_CRON = {'weekly': '0 4 * * 6', 'monthly': '0 4 15 * *'}      # jobs.VERIFY_CAL, as cron
RELEASES_PER_PASS = 60
RATE_SECONDS = 6 * 3600
RUN_TIMEOUT = 24 * 3600
BAD_SCHEDULE = 'not started: backup schedule has no occurrence'
NOT_STARTED = 3                 # what storageforge-job says when the key is not there

SCRIPTS = {    # the job's key on stdin, whichever way the run is started; a run as storageforge-job's own service would have it
    'run': lambda j: (f'if command -v ionice >/dev/null; then exec nice -n 10 ionice -c 3 {deploy.JOBBIN} run {j} --key-stdin; fi\n'
                      f'exec nice -n 10 {deploy.JOBBIN} run {j} --key-stdin\n'),
    'verify': lambda j: f'exec nice -n 10 {deploy.JOBBIN} verify {j} --key-stdin\n',
    'dryrun': lambda j: f'exec {deploy.JOBBIN} dryrun {j} --key-stdin\n',
}
BACKGROUND = ('run', 'verify')      # can take hours: a deploy task, polled like a deploy. A dry run answers the request

_lock = threading.Lock()
_started: dict[tuple[str, str], int] = {}       # (job, verb) -> when tick last started or refused it: a start that never reports is not tried again until its next time
_running: set[tuple[str, str]] = set()


def forget() -> None:
    """Tests only: what tick remembers."""
    with _lock:
        _started.clear()
        _running.clear()


def cron_of(schedule: str | None) -> str | None:
    """The schedule of a run job as cron, or None when StorageForge cannot read it (moves.normalize refuses that for a run job)."""
    from .scheduler import validate_cron
    s = (schedule or '').strip()
    if s in NAMED:
        return NAMED[s]
    return s if s and validate_cron(s) else None


def period(schedule: str | None) -> int:
    """The longest wait between runs, for staleness."""
    from .scheduler import period as cron_period
    cron = cron_of(schedule)
    return cron_period(cron) if cron else 86400


def wants(spec: dict) -> list[tuple[str, str, str]]:
    """What a run of this job takes on stdin: the repository key, recorded as run-repokey, and each credential, recorded as run."""
    bk = spec['backup']
    return [(bk['key_secret'], 'backup', 'run-repokey')] + [(c['secret'], 'backup', 'run') for c in bk.get('credentials') or []]


def may_run(conn, actor: str | None) -> bool:
    """Whether a scheduled start may still act as actor, the person who last deployed the job: a web account that is there, not disabled
    and holds deploy.apply. The CLI is the controller's own operator, who holds its database: there is no account to lose."""
    from . import users
    actor = actor or ''
    if actor.startswith('cli:'):
        return True
    if not actor.startswith('web:'):
        return False
    row = conn.one('SELECT role FROM users WHERE lower(username) = lower(:n) AND disabled_at IS NULL', {'n': actor[4:]})
    return bool(row) and 'deploy.apply' in users.permissions_of(conn, row['role'])


def as_schedule(actor: str) -> str:
    """deploy_runs.actor of a scheduled start: schedule:NAME, the account's name (a CLI deployer keeps its cli: prefix)."""
    return 'schedule:' + actor.removeprefix('web:')


def sensitive(conn, spec: dict) -> list[str]:
    """The secrets of this job marked sensitive, which a scheduled run cannot have released."""
    out = []
    for name, _, _ in wants(spec):
        m = secretstore.meta(conn, name)
        if m and (m.get('policy') or {}).get('sensitive') and name not in out:
            out.append(name)
    return out


def _job(conn, job):
    from . import jobs
    return jobs.get(conn, job) if isinstance(job, str) else job


def next_time(conn, job, now: int | float, verb: str = 'run') -> int | None:
    """When this run job is next due for verb (run or verify): the schedule's first time after the last start, the last time tick tried,
    or the deploy, whichever is latest. A time already passed means it is due now, once, however many times passed."""
    from .scheduler import next_run
    j = _job(conn, job)
    spec = j['spec']
    cron = cron_of(j['schedule']) if verb == 'run' else CHECK_CRON.get(spec.get('verify') or '')
    if not cron:
        return None
    kind = 'verify' if verb == 'verify' else 'run'
    last = conn.scalar('SELECT max(started_at) FROM job_runs WHERE job_id = :j AND kind = :k', {'j': j['id'], 'k': kind}) or 0
    with _lock:
        tried = _started.get((j['id'], verb), 0)
    return next_run(cron, max(int(last), int(tried), int(j['deployed_at'] or 0)))


def _failed(conn, jid: str, kind: str, message: str, at: int | None = None) -> None:
    """A run that did not start, as a run line, so the job's state and job-failed say why."""
    from . import jobs
    at = int(at or time.time())
    jobs.ingest(conn, {'run': str(uuid.uuid4()), 'job': jid, 'kind': kind, 'start': at, 'end': at, 'rc': NOT_STARTED,
                       'message': message[:2000]}, 'controller')


def start(db, conn, job, verb: str, actor: str, token: str | None) -> dict:
    """verb (run, verify or dryrun) of a run job on its host, with its key and credentials released for this start alone and sent on the
    signed run's stdin. A run or a check is a deploy task and this returns its group at once; a dry run returns what the host said."""
    j = _job(conn, job)
    jid, runner, spec = j['id'], j['runner'], j['spec']
    w, script, kind = wants(spec), SCRIPTS[verb](jid), 'verify' if verb == 'verify' else 'run'
    background = verb in BACKGROUND

    def go(gid=None):
        at = int(time.time())
        dispatch_error = None
        try:
            res = deploy.run(db, runner, script, kind='job-action', ref=f'{jid}:{verb}', mode='apply', actor=actor, group_id=gid,
                             data=secretstore.stream(db, runner, w, token), timeout=RUN_TIMEOUT if background else 600)
        except Exception as exc:        # never reached the host: said in the run line below
            dispatch_error = exc
            res = {'status': 'failed', 'output': str(exc)}
        finally:
            with _lock:
                _running.discard((jid, verb))
        out = str(res.get('output') or '')
        if background and res.get('status') != 'ok' and 'result: rc=' not in out:   # storageforge-job reports every run it began
            why = ' '.join(l.strip() for l in out.strip().splitlines()[-3:] if l.strip()) or res.get('status') or 'no answer'
            c = db.connect()
            try:
                _failed(c, jid, kind, f'could not start on {runner}: {why}', at)
            finally:
                c.close()
        if background and dispatch_error is not None:
            raise dispatch_error
        return res

    if not background:
        return go()
    with _lock:
        _running.add((jid, verb))
    try:
        gid = deploy.start_task(db, runner, 'job-action', f'{jid}:{verb}', actor, go)
    except Exception:
        with _lock:
            _running.discard((jid, verb))
        raise
    return {'status': 'ok', 'group': gid, 'run_id': None,
            'output': f'started the {"check" if verb == "verify" else verb} of {jid} on {runner}, with its key released for it: '
                      'it reports when it ends'}


def tick(db, now: float | None = None) -> int:
    """The run jobs due now, each started once as a deploy task. Returns how many started."""
    from . import errlog, jobs
    now = int(now or time.time())
    conn = db.connect()
    started, budget = 0, RELEASES_PER_PASS
    try:
        ids = [r[0] for r in conn.all("""SELECT job_id FROM jobs WHERE method = 'backup' AND removed_at IS NULL AND plan_id IS NOT NULL
                                          AND paused = 0 ORDER BY job_id""")]
        for jid in ids:
            try:
                j = jobs.get(conn, jid)
                spec = j['spec']
                if not jobs.run_mode(spec) or spec.get('retain_of') or spec.get('imported'):
                    continue
                for verb in ('run', 'verify'):
                    with _lock:
                        if (jid, verb) in _running:
                            continue
                    try:
                        due = next_time(conn, j, now, verb)
                    except ValueError:
                        message = f'{BAD_SCHEDULE}: {j["schedule"]}'
                        if not conn.scalar("""SELECT 1 FROM job_runs WHERE job_id = :j AND kind = :k AND via = 'controller'
                                              AND started_at >= :deployed AND message = :message LIMIT 1""",
                                           {'j': jid, 'k': verb, 'deployed': j['deployed_at'] or 0, 'message': message[:2000]}):
                            _failed(conn, jid, verb, message, now)
                        continue
                    if due is None or due > now:
                        continue
                    need = len(wants(spec))
                    if need > budget:
                        return started          # the enclave's release rate: the rest are still due in the next pass
                    with _lock:
                        _started[(jid, verb)] = now
                    kind, actor = ('verify' if verb == 'verify' else 'run'), spec.get('deployed_by')
                    if not may_run(conn, actor):
                        _failed(conn, jid, kind, f'not started: {actor or "nobody"}, who last deployed this job, can no longer deploy (the '
                                                 'account is gone, disabled or without deploy.apply), and a scheduled run acts as that person: '
                                                 'deploy its plan again as someone who can', now)
                        continue
                    bad = sensitive(conn, spec)
                    if bad:
                        _failed(conn, jid, kind, f'not started: the vault secret {", ".join(bad)} is marked sensitive, which needs a person\'s '
                                                 'step-up at each release, and a scheduled run has nobody to give it', now)
                        continue
                    budget -= need
                    start(db, conn, j, verb, as_schedule(actor), None)
                    started += 1
            except Exception:
                errlog.trace()
    finally:
        conn.close()
    return started
