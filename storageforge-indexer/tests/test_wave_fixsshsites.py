"""SSH that hosts run, under the post-quantum key exchange policy (the fixsshsites package of the post-quantum fix round, 2026-12-03).

What must hold: every ssh a script StorageForge writes starts on a host takes the policy's decision for its destination; an allowance of
classical key exchange a host-run artifact carries ends when its basis ends (the exception's expiry is carried to the host, which checks
its own clock, and what a host cannot learn by itself is recorded and shown); a conf written before the policy is strict, never classical,
and says so; the share drivers and rclone follow the policy too.

The scripts run in bash against stand-in ssh, scp, git, restic, borg and rclone that record their argv (test_wave_pqssh.stand_ins)."""
import json
import os
import re
import shutil
import subprocess
import time
import unittest
from pathlib import Path

from storageforge_index import alerts, cryptoinventory, jobs, jobscript, moves, pkglist, pqallow, pqpolicy, receiving, reinstall, scriptkit
from test_wave_pqssh import OPENSSH_10, PREFER, SHELLCHECK, STRICT, Db, calls, kex_of, stand_ins


def run_bash(path: Path, *args, env=None, timeout=60, cwd=None):
    return subprocess.run(['bash', str(path), *args], capture_output=True, text=True, timeout=timeout, cwd=cwd,
                          env={'PATH': os.environ['PATH'], 'HOME': os.environ.get('HOME', '/tmp'), **(env or {})})


class Sites(Db):
    """A generated script run in bash with the stand-ins first on PATH."""

    def write(self, name: str, text: str) -> Path:
        f = self.tmp / name
        f.write_text(text)
        f.chmod(0o755)
        self.assertEqual(subprocess.run(['bash', '-n', str(f)], capture_output=True).returncode, 0, name)
        return f


# ── bash-2, ssh-3: packages.sh --host and reinstall.sh --host ─────────────
class RemoteFlag(Sites):
    """Both scripts copy themselves to another machine with --host: the key exchange functions are there before that runs, and the
    policy's exceptions come with them."""

    def run_host(self, text: str, name: str, dest: str) -> list[list[str]]:
        log = self.use()
        f = self.write(name, text)
        r = run_bash(f, '--host', dest, cwd=self.tmp)
        self.assertNotIn('command not found', r.stderr)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        return [c for c in calls(log) if '-O' not in c]       # less the shared connection's close, on the way out

    def check(self, make, name: str):
        got = self.run_host(make(), name, 'admin@old')
        self.assertEqual([c[0] for c in got], ['ssh', 'scp', 'ssh'], 'it made a folder there, copied itself over and ran there')
        self.assertIn(str(self.tmp / name), got[1], 'the script itself was copied')
        self.assertEqual({k for c in got for k in kex_of(c)}, {STRICT}, 'no exception: post-quantum only')
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        got = self.run_host(make(), name, 'admin@old')
        self.assertEqual({k for c in got for k in kex_of(c)}, {PREFER}, 'old has an exception: the script carries it')
        got = self.run_host(make(), name, 'admin@nas')
        self.assertEqual({k for c in got for k in kex_of(c)}, {STRICT}, 'nas has none')

    def test_packages_sh_runs_on_another_host(self):
        self.check(lambda: pkglist.script({'packages': ['vim'], 'pm': 'apt'}, 'pc', conn=self.conn), 'packages.sh')

    def test_reinstall_sh_runs_on_another_host(self):
        v = {'host': 'pc', 'config_id': 1, 'captured_at': int(time.time()), 'body': {'mounts': [], 'files': {}}}
        self.check(lambda: reinstall.script(v, self.conn), 'reinstall.sh')

    def test_without_a_database_everything_is_strict(self):
        got = self.run_host(pkglist.script({'packages': ['vim'], 'pm': 'apt'}, 'pc'), 'packages.sh', 'admin@old')
        self.assertEqual({k for c in got for k in kex_of(c)}, {STRICT})



# ── downgrade-1, bash-3, ssh-5 (a): an allowance ends on the host when its basis ends ──
class HostClock(Sites):
    """sf_kex_mode, sf_kex_for and kex_for as a host runs them: a prefer that carries its end is strict from then on, by the host's own
    clock, and strict when the end or the clock cannot be read."""

    def sh(self, body: str, env=None, date_fails=False):
        bin_dir = self.tmp / 'bin-clock'
        if not bin_dir.exists():
            stand_ins(bin_dir, OPENSSH_10)
        d = bin_dir / 'date'
        if date_fails:
            d.write_text('#!/bin/sh\necho "date: cannot read the clock" >&2\nexit 1\n')
            d.chmod(0o755)
        elif d.exists():
            d.unlink()
        return subprocess.run(['bash', '-c', 'set -u\n' + pqpolicy.SHELL_FN + pqpolicy.KEX_FOR + body], capture_output=True, text=True,
                              timeout=30, cwd=self.tmp, env={'PATH': f'{bin_dir}:/usr/bin:/bin', **(env or {})})

    def test_a_prefer_ends_at_its_until(self):
        now = int(time.time())
        body = f'sf_kex_mode prefer; sf_kex_mode prefer@{now + 3600}; sf_kex_mode prefer@{now - 1}; sf_kex_mode prefer@soon; sf_kex_mode prefer@; sf_kex_mode strict@{now + 3600}'
        got = self.sh(body)
        self.assertEqual(got.stdout.split(), ['prefer', 'prefer', 'strict', 'strict', 'strict', 'strict'])
        self.assertIn('the allowance of classical SSH key exchange StorageForge wrote here ended', got.stderr)
        got = self.sh(f'sf_kex_mode prefer; sf_kex_mode prefer@{now + 3600}', date_fails=True)
        self.assertEqual(got.stdout.split(), ['prefer', 'strict'], 'no clock: an allowance that ends is over')

    def test_sf_kex_opt_and_kex_for_take_the_end(self):
        now = int(time.time())
        got = self.sh(f'sf_kex_opt prefer@{now + 3600}; sf_kex_opt prefer@{now - 5}; kex_for prefer {now + 3600}; kex_for prefer {now - 5}; '
                      'kex_for prefer ""; kex_for prefer garbage; kex_for strict')
        self.assertEqual(got.stdout.split(), ['-o' + PREFER, '-o' + STRICT, '-o' + PREFER, '-o' + STRICT, '-o' + PREFER, '-o' + STRICT, '-o' + STRICT])

    def test_sf_kex_for_checks_each_name_and_ignores_case(self):
        now = int(time.time())
        body = 'for d in OldNAS root@oldnas root@OLDNAS.lan "[10.0.0.6]" nas pc; do sf_kex_for "$d"; done'
        prefer = f'oldnas 10.0.0.6@{now + 3600} nas@{now - 10} pc@x'
        self.assertEqual(self.sh(body, env={'SF_KEX_PREFER': prefer}).stdout.split(), ['prefer', 'prefer', 'strict', 'prefer', 'strict', 'strict'])
        self.assertEqual(self.sh(body, env={'SF_KEX_PREFER': prefer}, date_fails=True).stdout.split(),
                         ['prefer', 'prefer', 'strict', 'strict', 'strict', 'strict'])

    def test_a_star_is_never_a_glob(self):
        (self.tmp / 'oldnas').write_text('')        # a file named like a host in the folder the script runs in
        got = self.sh('sf_kex_for nas; sf_kex_for oldnas', env={'SF_KEX_PREFER': 'pc'})
        self.assertEqual(got.stdout.split(), ['strict', 'strict'])
        got = self.sh('sf_kex_for nas', env={'SF_KEX_PREFER': '*'})
        self.assertEqual(got.stdout.split(), ['prefer'])

    def test_shell_vars_carry_each_exceptions_end(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance', 'gabe', days=7)
        pqpolicy.grant(self.conn, 'host', 'pc', 'appliance', 'gabe')
        until = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']
        line = pqpolicy.shell_vars(self.conn)
        words = re.fullmatch(r"SF_KEX_PREFER='(.*)'\n", line).group(1).split()
        want = {pqpolicy.entry(n, u) for n, u in pqpolicy.prefer_entries(self.conn)}
        self.assertEqual(set(words), want)
        self.assertIn(f'old@{until}', words)
        self.assertIn('pc', words)
        got = self.sh(line + 'sf_kex_for scan@old; sf_kex_for pc; sf_kex_for nas')
        self.assertEqual(got.stdout.split(), ['prefer', 'prefer', 'strict'])
        # the same script, read after the exception's end: the host's clock ends it (a stand-in date that says it is later)
        later = self.tmp / 'bin-later'
        later.mkdir()
        (later / 'date').write_text(f'#!/bin/sh\necho {until + 1}\n')
        (later / 'date').chmod(0o755)
        got = self.sh(line + f'PATH={later}:$PATH; sf_kex_for scan@old; sf_kex_for pc')
        self.assertEqual(got.stdout.split(), ['strict', 'prefer'])
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'gabe')
        self.assertEqual(pqpolicy.shell_vars(self.conn), "SF_KEX_PREFER='*'\n")

    def test_the_functions_pass_shellcheck(self):
        f = self.write('fn.sh', '#!/bin/bash\n' + pqpolicy.SHELL_FN + pqpolicy.KEX_FOR + 'sf_kex_opt "$(sf_kex_for "$1")"; kex_for prefer "$2"\n')
        if SHELLCHECK:
            r = subprocess.run([SHELLCHECK, '-S', 'warning', '-s', 'bash', str(f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)



def mirror_plan(pid: int, src: str = 'old', dst: str = 'nas', path: str = '/srv/a') -> dict:
    plan = moves.normalize({'name': f'p{pid}', 'steps': [{'id': 1, 'method': 'mirror', 'src': {'host': src, 'path': path},
                                                          'dst': {'host': dst, 'path': '/mnt/b' + path}, 'options': {'schedule': 'daily'}}]})
    plan['id'] = pid
    return plan


class Jobs(Sites):
    """storageforge-job and its confs, run in bash: the job script, a conf dir of its own, and stand-in ssh first on PATH."""

    def job(self, conf: str, jid: str, date: int | None = None):
        log = self.use()
        etc, var = self.tmp / 'etc', self.tmp / 'var'
        (etc / 'jobs').mkdir(parents=True, exist_ok=True)
        var.mkdir(exist_ok=True)
        (etc / 'jobs' / f'{jid}.conf').write_text(conf)
        f = self.tmp / 'storageforge-job'
        if not f.exists():
            f.write_text(jobscript.JOB_SCRIPT.replace('export LC_ALL=C PATH=', 'export LC_ALL=C PATH="$PATH":'))     # the stand-ins first, as other job tests do
            f.chmod(0o755)
        if date is not None:
            (self.bin / 'date').write_text(f'#!/bin/sh\n[ "$1" = +%s ] && {{ echo {date}; exit 0; }}\nexec /usr/bin/date "$@"\n')
            (self.bin / 'date').chmod(0o755)
        r = run_bash(f, 'test', jid, env={'STORAGEFORGE_JOB_ETC': str(etc), 'STORAGEFORGE_JOB_VAR': str(var)})
        return r, [k for c in calls(log) if c[0] == 'ssh' for k in kex_of(c)]

    def deployed(self, plan: dict, spec: dict | None = None, **over) -> dict:
        """A job of an earlier plan as the jobs table holds it; spec None: one a version before the policy stored (no key exchange)."""
        s = spec or {k: v for k, v in jobs.specs(self.conn, plan)[0].items() if 'kex' not in k}
        s.update(over)
        self.conn.execute("""INSERT INTO jobs (job_id, plan_id, step_id, name, method, runner_host, source_host, schedule, spec_json, token_hash, paused, deployed_at)
                             VALUES (:id, :p, 1, :n, :m, :r, :src, 'daily', :spec, 'x', 0, 1)""",
                          {'id': s['id'], 'p': plan['id'], 'n': s['name'], 'm': s['method'], 'r': s['runner'], 'src': s['source'], 'spec': json.dumps(s)})
        return s


# ── upgrade-1, downgrade-1 (a): every conf says its key exchange, and ends a prefer at its until ──
class JobConfs(Jobs):

    def test_every_conf_says_its_key_exchange_strict_too(self):
        spec, = jobs.specs(self.conn, mirror_plan(3))
        conf = jobs.conf_text(spec, None)
        for line in ('SRC_KEX=strict', "SRC_KEX_UNTIL=''", 'COMP_KEX=strict', "COMP_KEX_UNTIL=''", 'REPO_KEX=strict', "REPO_KEX_UNTIL=''"):
            self.assertIn(line + '\n', conf)
        r, kex = self.job(conf, spec['id'])
        self.assertEqual((r.returncode, kex), (0, [STRICT]), r.stderr)

    def test_a_prefer_under_an_exception_ends_with_it_on_the_hosts_clock(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=7)
        until = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']
        spec, = jobs.specs(self.conn, mirror_plan(3))
        conf = jobs.conf_text(spec, None)
        self.assertIn(f'SRC_KEX=prefer\nSRC_KEX_UNTIL={until}\n', conf)
        r, kex = self.job(conf, spec['id'])
        self.assertEqual((r.returncode, kex), (0, [PREFER]), r.stderr)
        r, kex = self.job(conf, spec['id'], date=until + 1)
        self.assertEqual(kex, [STRICT], 'eight days on, the same conf on the same host is post-quantum only')
        self.assertIn('ended', r.stderr)
        pqpolicy.revoke(self.conn, 'host', 'old')
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        spec, = jobs.specs(self.conn, mirror_plan(3))
        self.assertIn("SRC_KEX=prefer\nSRC_KEX_UNTIL=''\n", jobs.conf_text(spec, None), 'no end: no until')

    def test_a_conf_from_before_the_policy_runs_strict_and_says_so(self):
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'gabe')
        spec, = jobs.specs(self.conn, mirror_plan(3))
        conf = ''.join(line + '\n' for line in jobs.conf_text(spec, None).splitlines() if '_KEX' not in line)
        r, kex = self.job(conf, spec['id'])
        self.assertEqual((r.returncode, kex), (0, [STRICT]), 'strict, never classical, whatever the policy says now')
        self.assertIn("this job's conf was written before the post-quantum policy: plan it again", r.stderr)
        r, kex = self.job(jobs.conf_text(spec, None), spec['id'])
        self.assertEqual(kex, [PREFER])
        self.assertNotIn('before the post-quantum policy', r.stderr)


class OtherJobs(Jobs):
    """A plan that writes storageforge-job on a host writes the confs of the host's other jobs again, decided now, and says so first."""

    def nas_item(self, plan, mode='report'):
        return next(it for it in jobs.deploy_items(self.db, self.conn, plan, mode, None, 'test') if it['host'] == 'nas' and it['kind'] == 'jobs')

    def conf_in(self, script: str, jid: str) -> str:
        m = re.search(r"want_file /etc/storageforge/jobs/" + jid + r"\.conf 0644 <<'?(SF_\w+)'?\n(.*?)\n\1\n", script, re.S)
        self.assertIsNotNone(m, f'the conf of {jid} is written')
        return m.group(2) + '\n'

    def test_the_other_jobs_confs_come_with_the_job_script_decided_now(self):
        old_job = self.deployed(mirror_plan(9))
        self.assertEqual([j['id'] for j in jobs.stale_confs(self.conn)], [old_job['id']])
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=30)
        until = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']
        plan = mirror_plan(3, src='pc', path='/srv/c')
        script = self.nas_item(plan)['script']
        conf = self.conf_in(script, old_job['id'])
        self.assertIn(f'SRC_KEX=prefer\nSRC_KEX_UNTIL={until}\n', conf, 'the exception the source has now reaches the old job')
        r, kex = self.job(conf, old_job['id'])
        self.assertEqual(kex, [PREFER], r.stderr)
        # the check names it before the deploy
        items = [it for st in moves.check(self.conn, plan)['steps'] for it in st['items']]
        self.assertIn({'level': 'note', 'text': 'deploying this writes storageforge-job on nas again, and with it the confs of its other jobs, '
                                                f'with the key exchange decided now: {old_job["id"]}'}, items)
        # applied: the old job's stored spec carries what its conf now says, and what it allows is recorded
        item = self.nas_item(plan, 'apply')
        item['on_ok']({'status': 'ok'})
        stored = jobs.get(self.conn, old_job['id'])['spec']
        self.assertEqual((stored['src_kex'], stored['src_kex_until'], stored['kex_conf']), ('prefer', until, 1))
        self.assertEqual(jobs.stale_confs(self.conn), [])
        rec = {(r['kind'], r['item'], r['host']): r['destinations'] for r in pqallow.recorded(self.conn)}
        self.assertEqual(rec, {('job', old_job['id'], 'nas'): [['host', 'old', until]]}, 'the new job reaches pc, strict: nothing recorded')

    def test_the_check_says_what_strict_does_to_another_job(self):
        old_job = self.deployed(mirror_plan(9))
        pqpolicy.record(self.conn, 'host', 'old', 22, '10.0.0.6', ['curve25519-sha256', 'ecdh-sha2-nistp256'], 'SSH-2.0-OpenSSH_8.0')
        plan = mirror_plan(3, src='pc', path='/srv/c')
        warns = [it['text'] for st in moves.check(self.conn, plan)['steps'] for it in st['items'] if it['level'] == 'warn' and old_job['id'] in it['text']]
        self.assertEqual(len(warns), 1, warns)
        self.assertIn('reaches old, which offers classical key exchange only (curve25519-sha256,ecdh-sha2-nistp256)', warns[0])
        self.assertIn('refuses at its first ssh', warns[0])
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        warns = [it for st in moves.check(self.conn, plan)['steps'] for it in st['items'] if it['level'] == 'warn' and old_job['id'] in it['text']]
        self.assertEqual(warns, [], 'with an exception its conf allows it')

    def test_a_job_whose_conf_cannot_be_written_again_is_listed_as_strict(self):
        spec = {k: v for k, v in jobs.specs(self.conn, mirror_plan(9))[0].items() if 'kex' not in k}
        del spec['dst_mount']
        old_job = self.deployed(mirror_plan(9), spec)
        plan = mirror_plan(3, src='pc', path='/srv/c')
        script = self.nas_item(plan)['script']
        self.assertNotIn(f'/etc/storageforge/jobs/{old_job["id"]}.conf', script)
        self.assertIn(f'job {old_job["id"]}: its stored spec lacks what a conf needs', script)
        self.assertIn('runs post-quantum only (strict) until its plan is deployed again', script)
        warns = [it['text'] for st in moves.check(self.conn, plan)['steps'] for it in st['items'] if it['level'] == 'warn']
        self.assertTrue(any(t.startswith(f'job {old_job["id"]} on nas will run strict') for t in warns), warns)
        self.assertEqual(subprocess.run(['bash', '-n'], input=script, text=True).returncode, 0)

    def test_a_receive_setup_writes_them_too(self):
        old_job = self.deployed(mirror_plan(9))
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'gabe')
        send = {'id': 's1', 'tool': 'btrfs', 'sender': 'pc', 'root': '/srv/in', 'prefix': 'd-', 'keep': 3, 'recursive': False}
        script = receiving.receive_script('r1-', 'sends', 'nas', [send], None, others=jobs.other_jobs(self.conn, 'nas'))
        self.assertIn("SRC_KEX=prefer\nSRC_KEX_UNTIL=''\n", self.conf_in(script, old_job['id']))
        self.assertEqual(subprocess.run(['bash', '-n'], input=script, text=True).returncode, 0)


# ── downgrade-1, bash-3, ssh-5 (b): what a host cannot learn by itself is recorded and shown ──
class Allowances(Jobs):

    def inventory_rows(self):
        return [r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn)) if r['id'].startswith('ssh-kex-installed:')]

    def deploy(self, plan):
        item = next(it for it in jobs.deploy_items(self.db, self.conn, plan, 'apply', None, 'test') if it['host'] == 'nas' and it['kind'] == 'jobs')
        item['on_ok']({'status': 'ok'})

    def test_nothing_allowed_nothing_recorded(self):
        self.deploy(mirror_plan(3))
        self.assertEqual(pqallow.recorded(self.conn), [])
        self.assertEqual(pqallow.stale(self.conn), [])

    def test_a_revoked_exception_shows_until_the_job_is_planned_again(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=30)
        self.deploy(mirror_plan(3))
        self.assertEqual(pqallow.stale(self.conn), [], 'the exception is there')
        self.assertEqual(self.inventory_rows(), [])
        pqpolicy.revoke(self.conn, 'host', 'old')
        row, = self.inventory_rows()
        self.assertEqual((row['id'], row['status']), ('ssh-kex-installed:nas:old', 'needs-action'))
        self.assertIn('1 installed script on nas still allows classical key exchange to old: plan it again', row['detail'])
        got = alerts.problems(self.conn)
        self.assertEqual(got['pq-allowance:nas:old'][0::4], ('pq-allowance', 'warn'))
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=3)
        self.assertEqual([r['lost'] for r in pqallow.stale(self.conn)], [['old']], 'granted again for less time than the conf says')
        self.deploy(mirror_plan(3))
        self.assertEqual(pqallow.stale(self.conn), [], 'planned again: the conf says the new end')
        pqpolicy.revoke(self.conn, 'host', 'old')
        self.deploy(mirror_plan(3))
        self.assertEqual((pqallow.recorded(self.conn), self.inventory_rows()), ([], []), 'planned again under strict: nothing is allowed')
        self.assertNotIn('pq-allowance:nas:old', alerts.problems(self.conn))

    def test_an_end_the_host_checks_itself_is_not_listed(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=1)
        self.deploy(mirror_plan(3))
        until = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']
        self.assertEqual(pqallow.stale(self.conn, now=until + 1), [])

    def test_the_policy_going_back_to_strict_shows_every_prefer_it_left(self):
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'gabe')
        self.deploy(mirror_plan(3))
        pqallow.record(self.conn, 'task', 'nightly', 'pc', pqallow.from_entries(pqpolicy.script_entries(self.conn)))
        self.assertEqual(pqallow.stale(self.conn), [])
        pqpolicy.set_policy_mode(self.conn, 'strict', 'gabe')
        self.assertEqual(sorted((r['kind'], r['host'], tuple(r['lost'])) for r in pqallow.stale(self.conn)),
                         [('job', 'nas', ('old',)), ('task', 'pc', ('*',))])
        titles = sorted(r['detail'] for r in self.inventory_rows())
        self.assertIn('to every host (the prefer policy)', titles[1])
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        self.assertEqual([r['kind'] for r in pqallow.stale(self.conn)], ['task'], 'old has an exception now: the job conf is covered')


# ── ssh-12, downgrade-1 (a): a move script decides each step's hosts in Python, and a timer works it out at each run ──
class MoveSteps(Sites):
    """A move plan's steps carry the mode StorageForge decided for the host each step names, whatever login reaches it; a timer it
    installs starts the wrapper, which ends a prefer at its until by the host's clock; what the timers allow is recorded."""

    def setUp(self):
        super().setUp()
        self.me = os.uname().nodename
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json) VALUES (:n, '10.0.0.8', 22, 'scan', '{}')",
                          {'n': self.me})

    def test_each_step_takes_its_hosts_mode_whatever_the_login(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=7)
        until = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']
        plan = moves.normalize({'name': 'p', 'steps': [
            {'id': 1, 'method': 'copy', 'src': {'host': 'old', 'path': '/srv/a'}, 'dst': {'host': self.me, 'path': str(self.tmp / 'a')},
             'options': {'src_login': 'root@OLD.lan'}},
            {'id': 2, 'method': 'copy', 'src': {'host': 'nas', 'path': '/srv/b'}, 'dst': {'host': self.me, 'path': str(self.tmp / 'b')},
             'options': {'src_login': 'root@NAS'}}]})
        text = moves.script(self.conn, plan)
        self.assertEqual(re.search(r'^S_SRC_KEX=\((.*)\)$', text, re.M).group(1).split(), [f'prefer@{until}', 'strict'])
        log = self.use()
        run_bash(self.write('move.sh', text), cwd=self.tmp)
        got = [(c[c.index('-p') + 2], kex_of(c)) for c in calls(log) if c[0] == 'ssh']
        self.assertEqual({d: k for d, k in got}, {'root@OLD.lan': [PREFER], 'root@NAS': [STRICT]},
                         'the case of the login and its FQDN do not matter: the step names the host')
        pqpolicy.revoke(self.conn, 'host', 'old')
        self.assertEqual(re.search(r'^S_SRC_KEX=\((.*)\)$', moves.script(self.conn, plan), re.M).group(1).split(), ['strict', 'strict'])

    def wrapper(self, mode: str | None, now: int | None = None):
        log = self.use()
        w = self.write('sf-kex-ssh', scriptkit.KEX_SSH)
        arg = mode
        if mode is not None and mode.startswith('file:'):
            f = self.tmp / 'kex' / 'unit'
            f.parent.mkdir(exist_ok=True)
            f.write_text(mode[5:] + '\n')
            arg = str(f)
        elif mode is None:
            arg = str(self.tmp / 'kex' / 'missing')
        if now is not None:
            (self.bin / 'date').write_text(f'#!/bin/sh\necho {now}\n')
            (self.bin / 'date').chmod(0o755)
        r = run_bash(w, arg, '-o', 'BatchMode=yes', 'root@old', 'true')
        return r, [kex_of(c) for c in calls(log) if c[0] == 'ssh']

    def test_the_wrapper_works_the_mode_out_at_each_connection(self):
        now = int(time.time())
        self.assertEqual(self.wrapper('strict')[1], [[STRICT]])
        self.assertEqual(self.wrapper('prefer')[1], [[PREFER]])
        self.assertEqual(self.wrapper(f'file:prefer@{now + 3600}')[1], [[PREFER]])
        r, got = self.wrapper(f'file:prefer@{now + 3600}', now=now + 3601)
        self.assertEqual(got, [[STRICT]], 'the same unit, run after the end: strict by the clock of the host')
        self.assertIn('ended', r.stderr)
        self.assertEqual(self.wrapper(None)[1], [[STRICT]], 'no mode file: strict')
        r, got = self.wrapper('file:prefer@x')
        self.assertEqual(got, [[STRICT]])
        if SHELLCHECK:
            r = subprocess.run([SHELLCHECK, '-S', 'warning', '-s', 'bash', str(self.tmp / 'sf-kex-ssh')], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_the_timers_allowance_is_recorded(self):
        plan = mirror_plan(5)
        moves.script(self.conn, plan)
        self.assertEqual(pqallow.recorded(self.conn), [], 'strict: nothing to record')
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=30)
        until = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']
        text = moves.script(self.conn, plan)
        self.assertIn(f"S_SRC_KEX=(prefer@{until})", text)
        r, = pqallow.recorded(self.conn)
        self.assertEqual((r['kind'], r['item'], r['host'], r['destinations']), ('moves', '5', 'nas', [['host', 'old', until]]))
        pqpolicy.revoke(self.conn, 'host', 'old')
        self.assertEqual([(g['host'], g['destination']) for g in pqallow.by_destination(self.conn)], [('nas', 'old')])
        moves.script(self.conn, plan)
        self.assertEqual(pqallow.recorded(self.conn), [], 'written again under strict')
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        plan['steps'][0]['method'] = 'copy'
        moves.script(self.conn, plan)
        self.assertEqual(pqallow.recorded(self.conn), [], 'a copy installs no timer: nothing stays on the host')


if __name__ == '__main__':
    unittest.main()
