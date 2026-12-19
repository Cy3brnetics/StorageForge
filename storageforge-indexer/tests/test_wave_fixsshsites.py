"""SSH that hosts run, under the post-quantum key exchange policy (the fixsshsites package of the post-quantum fix round, 2026-12-03).

What must hold: every ssh a script StorageForge writes starts on a host takes the policy's decision for its destination; an allowance of
classical key exchange a host-run artifact carries ends when its basis ends (the exception's expiry is carried to the host, which checks
its own clock, and what a host cannot learn by itself is recorded and shown); a conf written before the policy is strict, never classical,
and says so; the share drivers and rclone follow the policy too.

The scripts run in bash against stand-in ssh, scp, git, restic, borg and rclone that record their argv (test_wave_pqssh.stand_ins)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import re
import shlex
import shutil
import subprocess
import time
import unittest
from pathlib import Path
from unittest import mock

from storageforge_index import alerts, cryptoinventory, gitrepos, jobs, jobscript, moves, netshares, pkglist, pqallow, pqpolicy, rclone, receiving, reinstall, scriptkit, share_rclone, share_sftp, shares, steps_archive, steps_restoretest, tasks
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
        m = re.search(r"other_conf /etc/storageforge/jobs/" + jid + r"\.conf <<'?(SF_\w+)'?\n(.*?)\n\1\n", script, re.S)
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

    def test_the_check_compares_the_index_once(self):
        # what deploying it does to the other jobs is worked out from the check being made, not from a second one
        self.deployed(mirror_plan(9))
        plan = mirror_plan(3, src='pc', path='/srv/c')
        real = moves.check
        with mock.patch.object(moves, 'check', side_effect=real) as spy:
            items = [it['text'] for st in moves.check(self.conn, plan)['steps'] for it in st['items']]
        self.assertEqual(spy.call_count, 1)
        self.assertTrue(any('the confs of its other jobs' in t for t in items), items)
        self.assertEqual(jobs.specs(self.conn, plan, real(self.conn, plan, others=False)), jobs.specs(self.conn, plan))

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

    def test_the_owning_plans_records_take_the_new_conf(self):
        # the host's drift check runs sha256sum -c on every plan's records: another plan's conf written again is no change by hand there,
        # and stays out of this plan's records, which would call it removed by hand once its own plan drops it
        old_job = self.deployed(mirror_plan(9))
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=30)
        section = jobs._other_jobs_section(jobs.other_jobs(self.conn, 'nas'))
        etc, managed = self.tmp / 'etc', self.tmp / 'managed'
        conf = etc / f'{old_job["id"]}.conf'
        etc.mkdir()
        managed.mkdir()
        conf.write_text('SRC=old:/srv/a\n')                     # as the plan before the policy wrote it
        theirs, mine = managed / 'jobs-p9-.sha256', managed / 'jobs-p3-.sha256'
        subprocess.run(f'sha256sum {conf} >{theirs}', shell=True, check=True)
        body = ('set -u\n' + jobs.HOST_FUNCS + f'MANAGED={managed}\nAPPLY=1 PREFIX=p3-\n'
                'install() { local a=("$@"); mkdir -p "${a[-1]%/*}"; cp "${a[-2]}" "${a[-1]}"; }\n'
                + section.replace('/etc/storageforge/jobs/', f'{etc}/')
                + f'sums=(); for f in "${{WANT[@]-}}"; do [[ -n $f ]] && sums+=("$f"); done\n'
                f'if ((${{#sums[@]}})); then sha256sum "${{sums[@]}}" >{mine}; fi\n')
        r = subprocess.run(['bash', '-c', body], capture_output=True, text=True, timeout=30)
        self.assertIn('SRC_KEX=prefer', conf.read_text(), r.stdout + r.stderr)
        check = subprocess.run(['sha256sum', '-c', str(theirs)], capture_output=True, text=True)
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        self.assertFalse(mine.exists() and str(conf) in mine.read_text(), "not in this plan's records")
        # a conf that is not what this run brought (it could not be written) keeps the record as it was, so the drift still shows
        conf.write_text('changed by hand\n')
        subprocess.run(['bash', '-c', body.replace('cp "${a[-2]}" "${a[-1]}"', 'false')], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(subprocess.run(['sha256sum', '-c', str(theirs)], capture_output=True).returncode, 0)

    def test_the_other_plans_records_take_the_new_job_script(self):
        # storageforge-job changed with this round: the first plan deployed on a host writes it again, and every other plan's records there
        # name the old one, which the drift check would call changed by hand until each plan was deployed again
        bindir, managed = self.tmp / 'sbin', self.tmp / 'managed'
        bindir.mkdir()
        managed.mkdir()
        prog = bindir / 'storageforge-job'
        prog.write_text('#!/bin/bash\n# storageforge-job as the plan before this round wrote it\n')
        theirs = managed / 'jobs-p9-.sha256'
        subprocess.run(f'sha256sum {prog} >{theirs}', shell=True, check=True)
        section = jobs._heredoc(f'want_file {prog} 0755', jobscript.JOB_SCRIPT)
        stub = 'install() { local a=("$@"); mkdir -p "${a[-1]%/*}"; cp "${a[-2]}" "${a[-1]}"; }\n'
        def run(body_section: str, failing: bool = False):
            body = ('set -u\n' + jobs.HOST_FUNCS + f'MANAGED={managed}\nSELF_BIN={prog}\nAPPLY=1 PREFIX=p3-\n'
                    + (stub.replace('cp "${a[-2]}" "${a[-1]}"', 'false') if failing else stub)
                    + body_section + 'if ((APPLY)); then\n' + jobs.JOBBIN_RECORDS + 'fi\n')
            (self.tmp / 'run.sh').write_text(body)        # too long for one argument: the job script is in it
            return subprocess.run(['bash', str(self.tmp / 'run.sh')], capture_output=True, text=True, timeout=30)
        r = run(section)
        self.assertEqual(prog.read_text(), jobscript.JOB_SCRIPT, r.stdout + r.stderr)
        check = subprocess.run(['sha256sum', '-c', str(theirs)], capture_output=True, text=True)
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        # a copy that is not what this run brought (it could not be written) keeps the record as it was, so the drift still shows
        prog.write_text('changed by hand\n')
        run(section, failing=True)
        self.assertNotEqual(subprocess.run(['sha256sum', '-c', str(theirs)], capture_output=True).returncode, 0)
        # and a run that does not write storageforge-job leaves the records alone, whatever the program holds now
        run('')
        self.assertNotEqual(subprocess.run(['sha256sum', '-c', str(theirs)], capture_output=True).returncode, 0)
        # both kinds of script that write it do this at their end
        job_script = self.nas_item(mirror_plan(3, src='pc', path='/srv/c'), 'apply')['script']
        send = {'id': 's1', 'tool': 'btrfs', 'sender': 'pc', 'root': '/srv/in', 'prefix': 'd-', 'keep': 3, 'recursive': False}
        recv_script = receiving.receive_script('r1-', 'sends', 'nas', [send], None, others=[])
        for text in (job_script, recv_script):
            self.assertIn(jobs.JOBBIN_RECORDS, text)
            self.assertLess(text.index(f'want_file {jobs.deploy.JOBBIN} 0755'), text.index(jobs.JOBBIN_RECORDS))
            self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True).returncode, 0)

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
        pqallow.record(self.conn, 'task', 'nightly', 'pc', [('name', n, u) for n, u in pqpolicy.script_entries(self.conn)])
        self.assertEqual(pqallow.stale(self.conn), [])
        pqpolicy.set_policy_mode(self.conn, 'strict', 'gabe')
        self.assertEqual(sorted((r['kind'], r['host'], tuple(r['lost'])) for r in pqallow.stale(self.conn)),
                         [('job', 'nas', ('old',)), ('task', 'pc', ('*',))])
        titles = sorted(r['detail'] for r in self.inventory_rows())
        self.assertIn('to every host (the prefer policy)', titles[1])
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        self.assertEqual([r['kind'] for r in pqallow.stale(self.conn)], ['task'], 'old has an exception now: the job conf is covered')


class AllowanceLifetime(Jobs):
    """A record lives as long as its artifact on the host: a job removed from its plan or now run by another host, a task or schedule
    taken off, a deleted move plan or a host its steps no longer name take theirs with them. Each schedule's installed script is
    recorded; the basis is the one the artifact was written under."""

    def setUp(self):
        super().setUp()
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=30)
        self.until = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']

    def rows(self):
        return sorted((r['kind'], r['item'], r['host']) for r in pqallow.recorded(self.conn))

    def apply(self, plan):
        for it in jobs.deploy_items(self.db, self.conn, plan, 'apply', None, 'test'):
            if it.get('on_ok'):
                it['on_ok']({'status': 'ok'})

    def test_a_job_removed_from_its_plan_takes_its_record(self):
        self.apply(mirror_plan(3))
        self.assertEqual(self.rows(), [('job', 'p3-1', 'nas')])
        empty = moves.normalize({'name': 'p3', 'steps': []})
        empty['id'] = 3
        self.apply(empty)
        self.assertEqual(self.rows(), [])
        pqpolicy.revoke(self.conn, 'host', 'old')
        self.assertEqual(pqallow.stale(self.conn), [], 'nothing left on nas allows it')

    def test_a_job_whose_runner_moves_leaves_no_record_behind(self):
        self.apply(mirror_plan(3))
        self.apply(mirror_plan(3, dst='pc'))
        self.assertEqual(self.rows(), [('job', 'p3-1', 'pc')])

    def test_another_plans_jobs_keep_theirs(self):
        self.apply(mirror_plan(3))
        self.apply(mirror_plan(4, path='/srv/d'))
        self.assertEqual(self.rows(), [('job', 'p3-1', 'nas'), ('job', 'p4-1', 'nas')])

    def test_a_task_taken_off_or_deleted_takes_its_record(self):
        task = {'name': 'Nightly', 'host': 'nas', 'schedule': 'daily', 'blocks': [
            {'type': 'rsync', 'params': {'src_host': 'root@old', 'src': '/srv/a', 'dst': '/mnt/b'}}]}
        tid = tasks.save_task(self.conn, task, 'test')
        task = {**task, 'id': tid}
        self.run_items(tasks.deploy_items(self.db, self.conn, task, 'apply', 'test'))
        self.assertEqual(self.rows(), [('task', str(tid), 'nas')])
        # the same task in a schedule's copy (owner s7) is that schedule's: the task's own record stays as it is
        allows = {}
        tasks.script(self.conn, {**task, 'schedule': ''}, owner='s7', allows=allows)
        self.assertEqual((allows, self.rows()), ({}, [('task', str(tid), 'nas')]))
        self.run_items(tasks.deploy_items(self.db, self.conn, task, 'apply', 'test', remove=True))
        self.assertEqual(self.rows(), [], 'uninstalled')
        self.run_items(tasks.deploy_items(self.db, self.conn, task, 'apply', 'test'))
        tasks.delete_task(self.conn, tid)
        self.assertEqual(self.rows(), [], 'deleted')

    def test_a_move_plans_host_it_no_longer_names_and_a_deleted_plan_lose_theirs(self):
        pid = moves.save_plan(self.conn, mirror_plan(0), 'test')
        plan = {**moves.get_plan(self.conn, pid), 'id': pid}

        def hand_out():
            allows = {}
            moves.script(self.conn, plan, allows=allows)
            pqallow.handed_out(self.conn, allows)
        hand_out()
        self.assertEqual(self.rows(), [('moves', str(pid), 'nas')])
        plan['steps'][0]['dst']['host'] = 'pc'
        hand_out()
        # a move plan's script is run by hand: nas may still hold its timer, so its record stays until acknowledged (pm-sshseam-1)
        self.assertEqual(self.rows(), [('moves', str(pid), 'nas'), ('moves', str(pid), 'pc')])
        moves.delete_plan(self.conn, pid)
        self.assertEqual(self.rows(), [])

    def schedule(self, ref):
        from storageforge_index import scheduler
        s, _ = scheduler.create_schedule(self.conn, {'name': 'nightly', 'host': 'nas', 'cron_expr': '0 3 * * *', 'task_type': 'task',
                                                     'task_ref': str(ref)}, 'test')
        return scheduler, s

    def run_items(self, items):
        for it in items:
            if it.get('on_ok'):
                it['on_ok']({'status': 'ok'})

    def test_a_schedules_installed_script_is_recorded_and_shown_once_its_basis_is_gone(self):
        tid = tasks.save_task(self.conn, {'name': 'Pull', 'host': 'nas', 'schedule': '', 'blocks': [
            {'type': 'rsync', 'params': {'src_host': 'root@old', 'src': '/srv/a', 'dst': '/mnt/b'}}]}, 'test')
        scheduler, s = self.schedule(tid)
        self.run_items(scheduler.deploy_items(self.db, self.conn, s, 'report', None, 'test'))
        self.assertEqual(self.rows(), [], 'a dry run installs nothing')
        self.run_items(scheduler.deploy_items(self.db, self.conn, s, 'apply', None, 'test'))
        r, = pqallow.recorded(self.conn)
        sid = str(s['schedule_id'])
        self.assertEqual((r['kind'], r['item'], r['host'], r['basis']), ('schedule', sid, 'nas', 'exception'))
        self.assertIn(['host', 'old', self.until], r['destinations'], 'the rsync login it names')
        self.assertEqual(pqallow.stale(self.conn), [])
        pqpolicy.revoke(self.conn, 'host', 'old')
        self.assertEqual([(g['host'], g['destination'], [a['kind'] for a in g['artifacts']]) for g in pqallow.by_destination(self.conn)
                          if g['destination'] == 'old'], [('nas', 'old', ['schedule'])])
        self.assertIn('schedule ' + sid, pqallow.say(pqallow.by_destination(self.conn)[0])[1])
        self.run_items(scheduler.deploy_items(self.db, self.conn, scheduler.get_schedule(self.conn, s['schedule_id']), 'apply', None, 'test',
                                              remove=True))
        self.assertEqual(self.rows(), [], 'taken off its host')

    def test_the_prefer_policy_is_recorded_as_the_basis(self):
        pqpolicy.revoke(self.conn, 'host', 'old')
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'gabe')
        self.apply(mirror_plan(3))
        tid = tasks.save_task(self.conn, {'name': 'Pull', 'host': 'nas', 'schedule': '', 'blocks': [
            {'type': 'rsync', 'params': {'src_host': 'root@old', 'src': '/srv/a', 'dst': '/mnt/b'}}]}, 'test')
        scheduler, s = self.schedule(tid)
        self.run_items(scheduler.deploy_items(self.db, self.conn, s, 'apply', None, 'test'))
        got = {r['kind']: r for r in pqallow.recorded(self.conn)}
        self.assertEqual({k: r['basis'] for k, r in got.items()}, {'job': 'policy', 'schedule': 'policy'})
        self.assertIn(['name', '*', None], got['schedule']['destinations'], 'its SF_KEX_PREFER is the prefer policy')
        pqpolicy.set_policy_mode(self.conn, 'strict', 'gabe')
        self.assertEqual(sorted((g['host'], g['destination']) for g in pqallow.by_destination(self.conn)), [('nas', '*'), ('nas', 'old')])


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

        def hand_out():
            allows = {}
            text = moves.script(self.conn, plan, allows=allows)
            pqallow.handed_out(self.conn, allows)
            return text, allows
        self.assertEqual(hand_out()[1], {('moves', 5, 'nas'): []})
        self.assertEqual(pqallow.recorded(self.conn), [], 'strict: nothing to record')
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=30)
        until = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']
        text, _ = hand_out()
        self.assertIn(f"S_SRC_KEX=(prefer@{until})", text)
        r, = pqallow.recorded(self.conn)
        self.assertEqual((r['kind'], r['item'], r['host'], r['destinations']), ('moves', '5', 'nas', [['host', 'old', until]]))
        self.assertTrue(r['handed_out_at'], 'it says it came from a script handed out')
        pqpolicy.revoke(self.conn, 'host', 'old')
        self.assertEqual([(g['host'], g['destination']) for g in pqallow.by_destination(self.conn)], [('nas', 'old')])
        hand_out()
        self.assertEqual(len(pqallow.recorded(self.conn)), 1, 'handed out again under strict: the timer installed by hand may still be there')
        plan['steps'][0]['method'] = 'copy'
        self.assertEqual(hand_out()[1], {('moves', 5, 'nas'): []}, 'a copy installs no timer: it allows nothing')


# ── ssh-12: a task's logins, an archive's compression host and a send's receiver are decided when the script is written ──
class TaskLogins(Sites):
    """The mode of each destination a task block, an archive or a send names is decided in Python for that host, whatever login or case
    reaches it; what a scheduled task allows is recorded."""

    def run_task(self, task: dict):
        """The task run without --run: it says each command it would run, rsync with its -e, after working the key exchange out."""
        self.use()
        f = self.write('t.sh', tasks.script(self.conn, task).replace('export LC_ALL=C PATH=', 'export LC_ALL=C PATH="$PATH":'))     # the stand-ins first
        r = run_bash(f, env={'STORAGEFORGE_TASK_STATE': str(self.tmp / 'state')}, cwd=self.tmp)
        out = []
        for line in r.stdout.splitlines():
            if 'rsync -aHAXS' in line:
                words = shlex.split(line.split('->', 1)[1])
                e = words[words.index('-e') + 1].split()
                out.append((words[-2].split(':')[0], [x[2:] for x in e if x.startswith('-oKexAlgorithms=')]))
        return r, out

    def test_a_tasks_rsync_takes_the_mode_of_the_host_it_names(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=7)
        (self.tmp / 'dst').mkdir()
        task = {'name': 'T', 'host': '', 'blocks': [
            {'type': 'rsync', 'params': {'src_host': 'root@OLD', 'src': '/srv/a', 'dst': str(self.tmp / 'dst')}},
            {'type': 'rsync', 'params': {'src_host': 'root@NAS', 'src': '/srv/b', 'dst': str(self.tmp / 'dst')}}]}
        r, got = self.run_task(task)
        self.assertEqual(got, [('root@OLD', [PREFER]), ('root@NAS', [STRICT])], r.stdout + r.stderr)
        pqpolicy.revoke(self.conn, 'host', 'old')
        r, got = self.run_task(task)
        self.assertEqual(got, [('root@OLD', [STRICT]), ('root@NAS', [STRICT])], r.stdout + r.stderr)

    def test_a_scheduled_tasks_allowance_is_recorded(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=7)
        until = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']
        task = {'name': 'Nightly', 'host': 'nas', 'schedule': 'daily', 'blocks': [
            {'type': 'rsync', 'params': {'src_host': 'root@old', 'src': '/srv/a', 'dst': '/mnt/b'}}]}
        task['id'] = tasks.save_task(self.conn, task, 'test')
        tid = str(task['id'])

        def install():
            for it in tasks.deploy_items(self.db, self.conn, task, 'apply', 'test'):
                if it.get('on_ok'):
                    it['on_ok']({'status': 'ok'})
        tasks.script(self.conn, task)
        self.assertEqual(pqallow.recorded(self.conn), [], 'written, not installed: nothing recorded (pm-sshseam-1)')
        install()
        r, = pqallow.recorded(self.conn)
        self.assertEqual((r['kind'], r['item'], r['host'], r['destinations']), ('task', tid, 'nas', [['host', 'old', until]]))
        pqpolicy.revoke(self.conn, 'host', 'old')
        self.assertEqual([(g['host'], g['destination']) for g in pqallow.by_destination(self.conn)], [('nas', 'old')])
        tasks.script(self.conn, task)
        self.assertEqual(len(pqallow.recorded(self.conn)), 1, 'written again, not installed: the record stays')
        install()
        self.assertEqual(pqallow.recorded(self.conn), [], 'installed again under strict')

    def test_an_archives_compression_host_is_decided_for_that_host(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        args = lambda h: steps_archive._args_archive(self.conn, {'host': 'nas', 'params': {'compress_host': h}})  # noqa: E731
        self.assertEqual(args('OLD'), ['scan@10.0.0.6', '22', 'prefer'])
        self.assertEqual(args('pc'), ['scan@10.0.0.7', '22', 'strict'])
        self.assertEqual(args(''), ['', '', ''])
        # the function as a change plan runs it, with a stand-in ssh: the third word is the mode
        log = self.use()
        src = self.tmp / 'src'
        src.mkdir()
        (src / 'a').write_text('x')
        body = ('set -u\n' + pqpolicy.SHELL_FN + 'conflict() { echo "CONFLICT $*"; }; act() { return 1; }; need() { return 0; }; '
                'later() { :; }; ok() { :; }\n' + steps_archive.BASH.replace('@@COMPRESS_KIT@@', scriptkit.COMPRESS_KIT)
                + f'\nt_archive {src} {self.tmp / "a.tar.zst"} zstd-ultra 1 "" OLD scan@10.0.0.6 22 prefer\n'
                + f't_archive {src} {self.tmp / "b.tar.zst"} zstd-ultra 1 "" pc scan@10.0.0.7 22\n')
        r = subprocess.run(['bash', '-c', body], capture_output=True, text=True, timeout=30)
        got = [(c[-2], kex_of(c)) for c in calls(log) if c[0] == 'ssh']
        self.assertEqual(got, [('scan@10.0.0.6', [PREFER]), ('scan@10.0.0.7', [STRICT])], r.stdout + r.stderr)

    def test_a_send_takes_the_mode_written_with_its_call(self):
        log = self.use()
        body = ('set -u\n' + pqpolicy.SHELL_FN + scriptkit.SEND_KIT
                + 'SEND_KEX=prefer send_to btrfs s1 OldNAS.lan 22 /r; there_ssh recv-probe\n'
                + 'send_to btrfs s2 10.0.0.6 22 /r; there_ssh recv-probe\n'
                + 'SF_KEX_PREFER=10.0.0.6; send_to btrfs s3 10.0.0.6 22 /r; there_ssh recv-probe\n')
        r = subprocess.run(['bash', '-c', body], capture_output=True, text=True, timeout=30)
        got = [(c[-2], kex_of(c)) for c in calls(log) if c[0] == 'ssh']
        self.assertEqual(got, [('storageforge-deploy@OldNAS.lan', [PREFER]), ('storageforge-deploy@10.0.0.6', [STRICT]),
                               ('storageforge-deploy@10.0.0.6', [PREFER])], r.stderr)
        snd = tasks.script(self.conn, {'name': 'S', 'host': 'nas', 'blocks': [
            {'type': 'btrfs_send', 'params': {'into': '/mnt/p/.snapshots', 'prefix': 'auto', 'dst_host': 'old', 'dst': '/mnt/b', 'keep': 3}}]})
        self.assertRegex(snd, r'(?m)^ +SEND_KEX=strict send_btrfs ')
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        snd = tasks.script(self.conn, {'name': 'S', 'host': 'nas', 'blocks': [
            {'type': 'btrfs_send', 'params': {'into': '/mnt/p/.snapshots', 'prefix': 'auto', 'dst_host': 'old', 'dst': '/mnt/b', 'keep': 3}}]})
        self.assertRegex(snd, r'(?m)^ +SEND_KEX=prefer send_btrfs ')


# ── bash-4, downgrade-1 (a): an SFTP mount takes no option that undoes its ssh, and its key exchange is worked out at each connection ──
SFTP_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl backup@pc'
SFTP_SHARE = {'protocol': 'SFTP', 'name': 'photos', 'path': '/mnt/pool/photos', 'clients': 'backup', 'settings': {},
              'mounts': [{'host': 'pc', 'path': '/mnt/photos', 'settings': {'user': 'backup', 'key_secret': 'pc-sftp-key', 'public_key': SFTP_KEY}}]}


class SftpMount(Sites):

    def setUp(self):
        super().setUp()
        self.conn.execute("UPDATE hosts SET host_keys = :k WHERE hostname = 'old'", {'k': json.dumps(['ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBASE64'])})

    def share(self, options: str = '') -> dict:
        m = {**SFTP_SHARE['mounts'][0], **({'options': options} if options else {})}
        return {**SFTP_SHARE, 'mounts': [m]}

    def test_options_that_would_undo_its_ssh_are_refused_everywhere(self):
        for bad in ('KexAlgorithms=curve25519-sha256', 'kexalgorithms=+diffie-hellman-group14-sha256', 'KEXALGORITHMS=-mlkem768x25519-sha256',
                    'KexAlgorithms=^curve25519-sha256', 'ssh_command=/bin/ssh', 'ssh_protocol=1', 'directport=22', 'passive',
                    'ProxyCommand=nc', 'UserKnownHostsFile=/dev/null', 'StrictHostKeyChecking=no', 'ControlPath=/tmp/c', '-F=/tmp/x'):
            with self.subTest(bad), self.assertRaises(ValueError):
                shares.save_export(self.db, self.conn, 'old', self.share('reconnect,' + bad), None, 'test')
            with self.assertRaisesRegex(ValueError, 'cannot be set on an SFTP mount' if '^' not in bad else 'fstab cannot take'):
                shares.validate(self.conn, 'old', self.share(bad))
        saved = shares.save_export(self.db, self.conn, 'old', self.share('cache=yes,idmap=user,uid=1000'), None, 'test')['export']
        self.assertEqual(saved['mounts'][0]['options'], 'cache=yes,idmap=user,uid=1000')
        # a design saved before the hook: the script refuses to carry it
        self.conn.execute("UPDATE host_design_sections SET body_json = replace(body_json, 'cache=yes', 'KexAlgorithms=curve25519-sha256')")
        self.assertTrue(any(x['level'] == 'crit' and 'cannot be set on an SFTP mount' in x['text'] for x in shares.check(self.conn, 'old')['items']))
        with self.assertRaises(ValueError):
            shares.script(self.conn, 'old')

    def mount(self, now: int | None = None):
        """client_sftp of the generated script, run with --apply's writes into a folder of the test; then the unit's ssh_command, run as
        sshfs runs it, with the stand-in ssh. Returns the key exchange ssh was given."""
        log = self.use()
        allows = {}
        text = shares.script(self.conn, 'old', allows=allows)
        wrapper = self.tmp / 'sf-kex-ssh'
        units, sftp = self.tmp / 'units', self.tmp / 'sftp'
        units.mkdir(exist_ok=True)
        (self.tmp / 'key').write_text('KEY')
        decl = re.search(r'(?ms)^SERVER=.*?^SF_KEX_PREFER=[^\n]*$', text).group(0)       # the values the script was written with
        mp = self.bin / 'mountpoint'
        mp.write_text('#!/bin/sh\nexit 0\n')
        mp.chmod(0o755)
        body = ('set -u\nAPPLY=1\n' + pqpolicy.SHELL_FN + scriptkit.KEX_SSH_FN.replace(scriptkit.KEX_SSH_PATH, str(wrapper)) + netshares.BASH
                + 'section() { :; }; need_cmd() { return 0; }; ok() { :; }; missing() { :; }; conflict() { echo "CONFLICT $*"; }\n'
                + f'secret() {{ echo {self.tmp}/key; }}; unit_file() {{ printf "%s\\n" "$2" >"{units}/$1"; }}; systemctl() {{ return 0; }}\n'
                + share_sftp.BASH.replace(scriptkit.KEX_SSH_PATH, str(wrapper)) + decl + '\nclient_sftp 0\n')
        r = subprocess.run(['bash', '-c', body], capture_output=True, text=True, timeout=30, env={**os.environ, 'SF_SFTP_DIR': str(sftp)})
        self.assertNotIn('CONFLICT', r.stdout, r.stdout + r.stderr)
        self.assertEqual(len(list(units.iterdir())), 1, r.stdout + r.stderr)
        pqallow.installed(self.conn, allows, 'pc')       # as the client's apply records it, once it has run (its on_ok)
        unit, = units.iterdir()
        exec_start = next(ln for ln in unit.read_text().splitlines() if ln.startswith('ExecStart='))
        words = shlex.split(exec_start[len('ExecStart='):])
        cmd = next(w for w in words if w.startswith('ssh_command=')).split('=', 1)[1].split()
        self.assertEqual(cmd[0], str(wrapper))
        if now is not None:
            (self.bin / 'date').write_text(f'#!/bin/sh\necho {now}\n')
            (self.bin / 'date').chmod(0o755)
        subprocess.run(['bash', *cmd, '-F', words[words.index('-F') + 1], '-oPort=22', 'backup@10.0.0.6', '-s', 'sftp'], timeout=30)
        cfg = (sftp / f'{words[words.index("-F") + 1].rsplit("/", 1)[1]}').read_text()
        return [kex_of(c) for c in calls(log) if c[0] == 'ssh'], cfg

    def test_the_mount_works_its_key_exchange_out_at_each_connection(self):
        shares.save_export(self.db, self.conn, 'old', self.share(), None, 'test')
        got, cfg = self.mount()
        self.assertEqual(got, [[STRICT]])
        self.assertIn('KexAlgorithms ' + STRICT.split('=', 1)[1], cfg, 'the config file holds the post-quantum floor')
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=7)
        until = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']
        got, _ = self.mount()
        self.assertEqual(got, [[PREFER]], 'the exception: the policy list for old first on the command line')
        got, _ = self.mount(now=until + 1)
        self.assertEqual(got, [[STRICT]], 'the same mount after the exception ended: strict by the client clock')
        r, = pqallow.recorded(self.conn)
        self.assertEqual((r['kind'], r['item'], r['host'], r['destinations']), ('share', 'old', 'pc', [['host', 'old', until]]))
        pqpolicy.revoke(self.conn, 'host', 'old')
        self.assertEqual([(g['host'], g['destination']) for g in pqallow.by_destination(self.conn)], [('pc', 'old')])
        shares.script(self.conn, 'old')
        self.assertEqual(len(pqallow.recorded(self.conn)), 1, 'written, not installed: the record stays (pm-sshseam-1)')
        self.mount()
        self.assertEqual(pqallow.recorded(self.conn), [], 'installed again under strict')


# ── downgrade-6: rclone sftp shares and the user's own rclone sftp remotes follow the policy ──
RCLONE = shutil.which('rclone')


class RcloneSftp(Sites):
    """An rclone share served as sftp: the client's config limits key_exchange to what the policy allows for the server, a client
    whose rclone has no post-quantum key exchange is refused under strict, and the plan check of a user's own remote says so too."""

    def setUp(self):
        super().setUp()
        self.port = 38000 + os.getpid() % 1000

    def save(self):
        share = {'protocol': 'RCLONE', 'name': 'cloud', 'path': '/srv/rcache', 'clients': '10.0.0.0/24',
                 'settings': {'backend': 'drive', 'serve_as': 'sftp', 'port': self.port, 'secret': 'gd', 'access_secret': 'login'},
                 'mounts': [{'host': 'pc', 'path': '/mnt/cloud', 'settings': {'secret': 'pc-login'}}]}
        shares.save_export(self.db, self.conn, 'old', share, None, 'test')

    def client(self, rclone_bin: Path | None = None, addr: str = '127.0.0.1', secret_extra: str = ''):
        """client_rclone of the generated script with --apply's writes into the test's folders, the mount unit left out; recorded as the
        client's apply records it once it has run."""
        allows = {}
        text = shares.script(self.conn, 'old', allows=allows)
        decl = re.search(r'(?ms)^SERVER=.*?^SF_KEX_PREFER=[^\n]*$', text).group(0).replace("SERVER_ADDR=10.0.0.6", f"SERVER_ADDR={addr}")
        secrets, conf = self.tmp / 'secrets', self.tmp / 'rclone'
        secrets.mkdir(exist_ok=True)
        (secrets / 'pc-login').write_text((f'user = u\npass = {self.obscured}\n' if RCLONE else 'user = u\n') + secret_extra)
        path = f'{rclone_bin}:{os.environ["PATH"]}' if rclone_bin else os.environ['PATH']
        body = ('set -u\nAPPLY=1\n' + pqpolicy.SHELL_FN + scriptkit.HELPERS + netshares.BASH
                + 'section() { :; }; ok() { :; }; missing() { :; }; act() { return 0; }; conflict() { echo "CONFLICT $*"; }\n'
                + share_rclone.BASH + 'rc_install() { return 0; }; rc_mount_unit() { echo "MOUNTED $2"; }\n' + decl + '\nclient_rclone 0\n')
        r = subprocess.run(['bash', '-c', body], capture_output=True, text=True, timeout=90,
                           env={**os.environ, 'PATH': path, 'SF_RCLONE_DIR': str(conf), 'SF_SECRET_DIR': str(secrets)})
        files = list(conf.glob('*.conf'))
        if r.returncode == 0 and 'CONFLICT' not in r.stdout:
            pqallow.installed(self.conn, allows, 'pc')
        return r.stdout + r.stderr, (files[0].read_text() if files else '')

    @property
    def obscured(self) -> str:
        return subprocess.run([RCLONE, 'obscure', 'p'], capture_output=True, text=True, check=True).stdout.strip()

    def kex_line(self, cfg: str) -> list[str]:
        return next((ln.split('=', 1)[1].split() for ln in cfg.splitlines() if ln.startswith('key_exchange')), [])

    @unittest.skipUnless(RCLONE, 'needs rclone')
    def test_strict_mounts_post_quantum_only_against_a_real_rclone_serve(self):
        data = self.tmp / 'data'
        data.mkdir()
        (data / 'f').write_text('x')
        serve = subprocess.Popen([RCLONE, 'serve', 'sftp', str(data), '--addr', f'127.0.0.1:{self.port}', '--user', 'u', '--pass', 'p'],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(serve.wait, 10)
        self.addCleanup(serve.terminate)
        time.sleep(1.5)
        self.save()
        out, cfg = self.client()
        self.assertEqual(self.kex_line(cfg), list(share_rclone.RC_PQ_KEX))
        self.assertNotIn('CONFLICT', out)
        self.assertIn('MOUNTED', out, 'the real rclone negotiated post-quantum key exchange with the real serve')

    def fake_rclone(self, version: str, knows_kex: bool, lsf: str) -> Path:
        """A stand-in rclone: its version, whether its sftp backend has key_exchange (rclone 1.61 added it), and what lsf does."""
        fake = self.tmp / f'rclone-{version}'
        fake.mkdir()
        (fake / 'rclone').write_text('#!/bin/bash\n'
                                     f'if [[ $1 == version ]]; then echo "rclone {version}"; exit 0; fi\n'
                                     'if [[ $1 == obscure ]]; then echo xx; exit 0; fi\n'
                                     'if [[ $1 == help ]]; then echo "--sftp-host string"; echo "--sftp-user string"; '
                                     + ('echo "--sftp-key-exchange SpaceSepList"; ' if knows_kex else '') + 'exit 0; fi\n'
                                     'if [[ $1 == lsf ]]; then echo LSF >>"${0%/*}/calls"; fi\n' + lsf)
        (fake / 'rclone').chmod(0o755)
        return fake

    def test_a_client_rclone_that_ignores_key_exchange_is_refused_under_strict(self):
        # rclone before 1.61 (Debian 12's 1.60.1, Ubuntu 22.04's 1.53) has no key_exchange: it ignores the line and connects classical
        fake = self.fake_rclone('v1.60.1-DEV', False, 'exit 0\n')
        self.save()
        out, cfg = self.client(fake)
        self.assertIn('CONFLICT rclone v1.60.1-DEV has no sftp key_exchange option (rclone 1.61 added it)', out)
        self.assertNotIn('MOUNTED', out)
        self.assertFalse((fake / 'calls').exists(), 'refused before it connects at all')

    def test_a_client_rclone_without_post_quantum_is_refused_under_strict(self):
        # an rclone that has key_exchange but whose SSH client has no ML-KEM drops the names it does not know and offers none
        fake = self.fake_rclone('v1.62.2', True,
                                'echo \'CRITICAL: could not connect SSH: ssh: handshake failed: ssh: no common algorithm for key exchange; '
                                'we offered: ["ext-info-c" "kex-strict-c-v00@openssh.com"], peer offered: ["curve25519-sha256"]\' >&2\nexit 1\n')
        self.save()
        out, cfg = self.client(fake)
        self.assertIn('CONFLICT rclone v1.62.2 has no post-quantum SSH key exchange', out)
        self.assertNotIn('MOUNTED', out)

    def test_the_vault_secret_cannot_undo_the_policys_key_exchange(self):
        # rclone keeps the last value of a key, and the secret's lines come after the policy's: its key_exchange and ssh are left out
        self.save()
        out, cfg = self.client(self.fake_rclone('v1.76.0', True, 'exit 0\n'), secret_extra='key_exchange = curve25519-sha256\nssh = ssh -o KexAlgorithms=curve25519-sha256 u@h\n')
        self.assertEqual([ln for ln in cfg.splitlines() if ln.startswith(('key_exchange', 'ssh '))],
                         ['key_exchange = ' + ' '.join(share_rclone.RC_PQ_KEX)])
        self.assertIn('user = u', cfg, "the secret's other lines are kept")

    def test_a_users_own_remote_on_an_rclone_that_ignores_key_exchange_is_not_mounted(self):
        fake = self.fake_rclone('v1.53.3-DEV', False, 'exit 0\n')
        conf = self.tmp / 'rclone'
        body = ('set -u\nAPPLY=1\n' + scriptkit.HELPERS + 'act() { return 0; }; conflict() { echo "CONFLICT $*"; }; ok() { :; }; doing() { :; }\n' + rclone.BASH
                + 'rc_install() { return 0; }; rc_mount_unit() { echo "MOUNTED $2"; }\n'
                + 't_rclone_mount box sftp data host=old,key_exchange=mlkem768x25519-sha256 "" "" "" "" /mnt/box\n'
                + 't_rclone_mount web webdav data url=http://old "" "" "" "" /mnt/web\n')
        r = subprocess.run(['bash', '-c', body], capture_output=True, text=True, timeout=30,
                           env={**os.environ, 'PATH': f'{fake}:{os.environ["PATH"]}', 'SF_RCLONE_DIR': str(conf)})
        self.assertIn('CONFLICT rclone v1.53.3-DEV has no sftp key_exchange option', r.stdout)
        self.assertEqual(r.stdout.count('MOUNTED'), 1, 'the webdav remote, which has no SSH, is mounted: ' + r.stdout + r.stderr)
        self.assertIn('MOUNTED web:data', r.stdout)

    def test_an_exception_adds_classical_and_is_shown_once_it_is_gone(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=7)
        until = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']
        self.save()
        # nothing listens there: the test connection under strict finds no answer and goes on
        client = None if RCLONE else self.fake_rclone('v1.76.0', True, 'echo "CRITICAL: couldn\'t connect SSH: dial tcp 127.0.0.1: connect: connection refused" >&2\nexit 1\n')
        out, cfg = self.client(client)
        self.assertEqual(self.kex_line(cfg), list(share_rclone.RC_PQ_KEX) + list(pqpolicy.CLASSICAL_KEX))
        r, = pqallow.recorded(self.conn)
        self.assertEqual((r['kind'], r['host'], r['destinations']), ('share', 'pc', [['host', 'old', until, False]]))
        self.assertEqual(pqallow.stale(self.conn), [])
        # the exception as it is once it has ended (granted again, a week before now, for seven days)
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=7, now=int(time.time()) - 8 * 86400)
        pqallow.record(self.conn, 'task', 9, 'pc', [('host', 'old', until)])       # one that ends it by its own clock, for comparison
        self.assertEqual([(r['kind'], r['lost']) for r in pqallow.stale(self.conn, now=until + 1)], [('share', ['old'])],
                         'its config cannot end it: listed once the exception has ended, where a task that can is not')
        pqallow.forget(self.conn, 'task', 9)
        pqpolicy.revoke(self.conn, 'host', 'old')
        out, cfg = self.client(client)
        self.assertEqual(self.kex_line(cfg), list(share_rclone.RC_PQ_KEX))
        self.assertEqual(pqallow.recorded(self.conn), [])

    def test_a_users_own_sftp_remote_is_critical_under_strict_unless_limited(self):
        def items(options):
            out = []
            rclone._check_sftp_kex(self.conn, options.split(','), lambda lv, t: out.append(lv))
            return out
        self.assertEqual(items('host=old,user=u'), ['crit'])
        self.assertEqual(items('host=old,key_exchange=curve25519-sha256'), ['crit'])
        self.assertEqual(items('host=old,key_exchange=mlkem768x25519-sha256'), [])
        self.assertEqual(items('host=old,key_exchange=mlkem768x25519-sha256,ssh=ssh'), ['crit'], 'an external ssh ignores key_exchange')
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        self.assertEqual(items('host=old,user=u'), ['warn'])
        self.assertEqual(items('host=old,key_exchange=curve25519-sha256'), [])
        self.assertEqual(items('host=nas,user=u'), ['crit'], 'nas has no exception')


# ── ssh-7: git sync and restore tests against ssh repositories carry the policy ──
class GitSync(Sites):
    """A git sync's fetch starts ssh through a wrapper of its own, with the key exchange the policy allows for each remote's host,
    whatever the repository's core.sshCommand or GIT_SSH say."""

    def repo(self) -> Path:
        r = self.tmp / 'repo'
        subprocess.run(['git', 'init', '-q', str(r)], check=True)
        subprocess.run(['git', '-C', str(r), 'remote', 'add', 'a', 'ssh://scan@OLD:2222/srv/x.git'], check=True)
        subprocess.run(['git', '-C', str(r), 'remote', 'add', 'b', 'scan@nas:/srv/y.git'], check=True)
        subprocess.run(['git', '-C', str(r), 'config', 'core.sshCommand', 'ssh -oKexAlgorithms=curve25519-sha256'], check=True)
        return r

    def fetch(self, r: Path) -> tuple[str, dict]:
        log = self.use()
        script = f'R={shlex.quote(str(r))}\nACT=fetch\n' + pqpolicy.shell_vars(self.conn) + gitrepos._SYNC_BASH
        p = subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=60,
                           env={**os.environ, 'TMPDIR': str(self.tmp), 'GIT_SSH': '/bin/false', 'GIT_SSH_COMMAND': 'ssh -oKexAlgorithms=curve25519-sha256'})
        got = {}
        for c in calls(log):
            if c[0] == 'ssh':
                host = next(w for w in c[1:] if '@' in w and not w.startswith('-'))
                got.setdefault(host, []).append(kex_of(c))
        return p.stdout + p.stderr, got

    def test_each_remote_takes_the_policy_for_its_host(self):
        r = self.repo()
        out, got = self.fetch(r)
        self.assertEqual(got, {'scan@OLD': [[STRICT]], 'scan@nas': [[STRICT]]}, out)
        self.assertIn('Notice: this repository sets core.sshCommand', out)
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=7)
        out, got = self.fetch(r)
        self.assertEqual(got, {'scan@OLD': [[PREFER]], 'scan@nas': [[STRICT]]}, out)
        self.assertEqual(list(r.parent.glob('tmp.*')), [], 'the wrapper went with the run')

    def test_the_new_host_side_kits_pass_shellcheck(self):
        texts = {'sync.sh': 'R=/x\nACT=fetch\n' + gitrepos._SYNC_BASH,
                 'git-ssh.sh': 'set -u\n' + pqpolicy.SHELL_FN + 'SF_KEX_PREFER=x\n' + scriptkit.GIT_SSH_BODY,
                 'sf-kex-ssh': scriptkit.KEX_SSH.split('\n', 1)[1],
                 'fns.sh': pqpolicy.SHELL_FN + scriptkit.KEX_SSH_FN + scriptkit.KEX_RSH_FN + 'sf_kex_ssh_install; sf_kex_mode_file /x strict; sf_kex_rsh strict\n'}
        for name, text in texts.items():
            f = self.write(name, '#!/bin/bash\n' + text)
            if SHELLCHECK:
                r = subprocess.run([SHELLCHECK, '-S', 'warning', '-s', 'bash', str(f)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, name + '\n' + r.stdout)


class RestoreTests(Sites):
    """A restore test of an sftp: or ssh:// repository decides the key exchange of the repository's host when it is written, and passes
    it to restic (sftp.args) and Borg (BORG_RSH), now and from its timer."""

    def stand_in(self, tool: str):
        f = self.bin / tool
        f.write_text('#!/bin/bash\n{ printf "%s" "${0##*/}"; printf "\\037%s" "$@"; printf "\\037BORG_RSH=%s" "${BORG_RSH:-}"; printf "\\n"; } >>'
                     + str(self.bin / 'calls') + '\nexit 1\n')
        f.chmod(0o755)

    def run_test(self, tool: str, repo: str, schedule: str = 'none'):
        self.use()
        self.stand_in(tool)
        src = self.tmp / 'src'
        src.mkdir(exist_ok=True)
        key = self.tmp / 'key'
        key.write_text('k')
        t = {'type': 'restore-test', 'host': 'pc', 'params': {'name': 'rt1', 'tool': tool, 'repo': repo, 'secret': 's', 'source': str(src),
                                                               'scratch': str(self.tmp / 'scratch'), 'sample': 5, 'schedule': schedule}}
        extra = steps_restoretest._args_of(self.conn, t)
        body = ('set -u\nAPPLY=1\n' + pqpolicy.SHELL_FN + 'ok() { :; }; info() { :; }; conflict() { echo "CONFLICT $*"; }\n'
                + steps_restoretest.BASH.replace(steps_restoretest.RT_DIR, str(self.tmp / 'rt'))
                + 'rt_restore_test rt1 ' + ' '.join(shlex.quote(w) for w in [tool, repo, str(key), str(src), str(self.tmp / 'scratch'), '5', *extra]) + '\n')
        r = subprocess.run(['bash', '-c', body], capture_output=True, text=True, timeout=60)
        return r, [c for c in calls(self.bin / 'calls') if c[0] == tool], extra

    def test_restic_sftp_takes_the_policy_of_the_repository_host(self):
        r, got, _ = self.run_test('restic', 'sftp:backup@OLD:/restic')
        self.assertTrue(got, r.stdout + r.stderr)
        self.assertEqual({a for c in got for a in c if a.startswith('sftp.args=')}, {'sftp.args=-o' + STRICT})
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=7)
        r, got, extra = self.run_test('restic', 'sftp:backup@OLD:/restic', 'weekly')
        self.assertEqual({a for c in got for a in c if a.startswith('sftp.args=')}, {'sftp.args=-o' + PREFER})
        self.assertEqual(pqallow.recorded(self.conn), [], 'writing the words records nothing (pm-sshseam-1)')
        until = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']
        t = {'type': 'restore-test', 'host': 'pc', 'params': {'name': 'rt1', 'tool': 'restic', 'repo': 'sftp:backup@OLD:/restic', 'schedule': 'weekly'}}
        self.assertEqual(steps_restoretest._allows(t, extra), ('restore-test', 'rt1', [('address', 'OLD', until)]))
        self.assertEqual(steps_restoretest._allows({**t, 'params': {**t['params'], 'schedule': 'none'}}, extra)[2], [], 'no timer stays')

    def test_borg_over_ssh_gets_borg_rsh(self):
        pqpolicy.grant(self.conn, 'host', 'nas', 'appliance with OpenSSH 8.4', 'gabe')
        for repo, want in (('ssh://backup@nas:2222/./borg', PREFER), ('backup@old:/borg', STRICT)):
            r, got, _ = self.run_test('borg', repo)
            self.assertTrue(got, r.stdout + r.stderr)
            self.assertEqual({a for c in got for a in c if a.startswith('BORG_RSH=')}, {'BORG_RSH=ssh -o' + want}, repo)

    def test_a_local_repository_gets_no_ssh_words(self):
        r, got, extra = self.run_test('restic', str(self.tmp / 'repo'))
        self.assertEqual(extra, [])
        self.assertFalse([a for c in got for a in c if a.startswith('sftp.args=')])

    def test_the_timer_works_the_key_exchange_out_at_each_run(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=7)
        until = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']
        self.use()
        self.stand_in('restic')
        src = self.tmp / 'src'
        src.mkdir()
        t = {'type': 'restore-test', 'host': 'pc', 'params': {'name': 'rt1', 'tool': 'restic', 'repo': 'sftp:backup@old:/r', 'secret': 's',
                                                               'source': str(src), 'scratch': str(self.tmp / 's'), 'sample': 5, 'schedule': 'weekly'}}
        extra = steps_restoretest._args_of(self.conn, t)
        lib, key = self.tmp / 'lib', self.tmp / 'key'
        key.write_text('k')
        body = ('set -u\nAPPLY=0\n' + pqpolicy.SHELL_FN + 'ok() { :; }; info() { :; }; conflict() { echo "CONFLICT $*"; }; act() { return 0; }\n'
                + steps_restoretest.BASH.replace(steps_restoretest.RT_LIB, str(lib)).replace(steps_restoretest.UNITS, str(self.tmp / 'units')).replace(steps_restoretest.RT_DIR, str(self.tmp / 'rt'))
                + f'rt_schedule rt1 restic sftp:backup@old:/r {key} {src} {self.tmp / "s"} 5 weekly ' + ' '.join(shlex.quote(w) for w in extra) + '\n')
        r = subprocess.run(['bash', '-c', body], capture_output=True, text=True, timeout=60)
        timer = lib / 'restore-test-rt1.sh'
        self.assertTrue(timer.exists(), r.stdout + r.stderr)
        for now, want in ((None, PREFER), (until + 1, STRICT)):
            (self.bin / 'calls').unlink(missing_ok=True)
            if now:
                (self.bin / 'date').write_text(f'#!/bin/sh\n[ "$1" = +%s ] && {{ echo {now}; exit 0; }}\nexec /usr/bin/date "$@"\n')
                (self.bin / 'date').chmod(0o755)
            subprocess.run(['bash', str(timer)], capture_output=True, text=True, timeout=60)
            got = [c for c in calls(self.bin / 'calls') if c[0] == 'restic']
            self.assertEqual({a for c in got for a in c if a.startswith('sftp.args=')}, {'sftp.args=-o' + want}, now)


if __name__ == '__main__':
    unittest.main()
