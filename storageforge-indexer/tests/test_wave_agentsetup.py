"""Agents enrolled under v0.6.11 get a working path to post-quantum signatures (pm-upgrade-1, pm-sigseam-1, pm-inventory-6), and
accepting an agent's changed ML-DSA-87 key is bound to the key the admin was shown (pm-sigseam-3).

The state v0.6.11 left behind: its setup pinned the controller's Ed25519 key alone in controller_signers, there is no pq_verifiers
row (migration 082 came after it), no ML-DSA-87 key is pinned for the agent, and its storageforge-agentctl answers apply without an
mldsa_public field at all (agent/src/bin/agentctl.rs:471 at v0.6.11). UpgradeFrom0611 makes that state with the real programs of
this tree and a stand-in for the old program's answer (the field taken out); RealV0611 runs the real v0.6.11 storageforge-agentctl and
agent, built from `git archive v0.6.11` with this run's release key, where STORAGEFORGE_TEST_V0611_AGENT names the folder they are in.
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import mldsa

import dbfactory
import test_agent
import test_agent_trust as trust
import test_wave_agent
from storageforge_index import agentguard, agentmonitor, agenttunnel, agentwatch, cli, cryptoinventory, deploy, permissions, pqsign, sfagent, vault

@contextlib.contextmanager
def as_v0611():
    """An install the way v0.6.11's controller made one: no ML-DSA twin, whatever the program, and no refusal of an apply to a host
    whose controller signers pinned Ed25519 alone (neither existed then)."""
    with mock.patch.object(sfagent, 'ensure_pq_key', return_value=None), mock.patch.object(sfagent, 'old_agentctl', return_value=False), \
            mock.patch.object(sfagent, 'pq_program', lambda conn, name, why: sfagent.agentctl_program(sfagent.host_arch(conn, name))):
        yield


def docker_that_inspects(case, agent: Path):
    """test_agent_guard's stand-in for docker, which answers inspect and diff as Docker does, so that the check from outside runs in
    full (test_agent's own answers neither and is a finding there); it starts the agent program named."""
    import test_agent_guard
    (case.host.bin / 'docker').unlink()
    (case.host.bin / 'docker').write_text(test_agent_guard.DOCKER)
    (case.host.bin / 'docker').chmod(0o755)
    var = case.host.root / 'var/lib/storageforge-agent'
    (case.host.dir / 'host.json').write_text(json.dumps({'agent': str(agent), 'etc': str(case.host.root / 'etc/storageforge-agent'),
                                                         'manifest': str(var / 'manifest'), 'state': str(var / 'state'), 'log': str(case.host.agent_log)}))


# v0.6.11's storageforge-agentctl answer to apply, field for field (agentctl.rs:471 at the tag): no mldsa_public key at all
V0611_APPLY = {'ok': True, 'counter': 2, 'manifest': 'a' * 64, 'runtime': 'docker', 'plugins': [], 'needs': {}, 'tunnel': None}

# The ways a manifest the setup found is set aside, each in the words the line uses, with the cause that can really leave it: a
# manifest this controller holds no copy of (an apply of this release or v0.6.11 whose answer was lost puts the delivery back), and
# the very bytes held here, whose copy is not this controller's own (a lost answer never leaves those on the host)
NO_COPY = 'this controller holds no copy of'
NO_COPY_CAUSE = 'an apply whose answer never came back leaves this, and so does this controller\'s database restored from before an apply'
NOT_ITS_OWN = 'whose copy here does not verify as this controller\'s own signature for this agent and machine'
NOT_ITS_OWN_CAUSE = ('its stored signature is not this controller\'s, or it names another agent or machine than the ones on record, which a '
                     'changed database row or another agent\'s or machine\'s copy leaves')
# and this controller's own manifest, where an apply beside a setup made through deploy access (nothing serialises the two) changed the
# copy after the setup was made from it: the setup carried another copy's signature, or none
BESIDE_CAUSE = ('an apply beside the setup, such as a Plugins save while it ran, changed this controller\'s copy after the setup was made from '
                'it (it carried no signature for this one)')
# and a manifest older than the copy of this controller's own held here, which the host was not running: what an apply of that copy
# leaves while it is still under way, or when the controller was stopped during it (a lost answer leaves the host ahead, never behind)
BEHIND = 'older than the copy this controller holds'
BEHIND_CAUSE = ('its copy has counter {counter}, and the host was not running it when the setup looked: an apply of it still under way beside '
                'the setup, or one the controller was stopped during, leaves this, and so does the host restored from before that apply')


def raw(key) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def b64(key) -> str:
    return pqsign.public_b64(raw(key))


def fp(key) -> str:
    return pqsign.fingerprint(raw(key))


def inventory(conn) -> dict:
    return {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(conn))}


class LostAnswer:
    """The state an apply of v0.6.11 whose answer never came back leaves behind, and what Set up again leaves of it."""

    def lost_answer(self) -> dict:
        """The state a v0.6.11 apply whose answer never came back leaves (SSH dropped, or its 900 s timeout during a pull): sfagent.apply
        raised the counter, the host took manifest N+1 (here naming the probe plugin, whose files then arrived), and its except path put
        agent_deliveries back to N and left manifest_sha at N. The host runs a manifest this controller holds no copy of, and passes the
        check from outside."""
        rows = self.conn.all('SELECT host, fingerprint, counter, manifest, signature, plugins_json, updated_at FROM agent_deliveries')
        sha_before = sfagent.get(self.conn, 'nas')['manifest_sha']
        desc, sig, kind = self.plugin('probe')
        with mock.patch.object(sfagent, 'old_agentctl', return_value=False):
            sfagent.apply(self.db, 'nas', [(desc, sig, kind)], actor='test')
        self.put_plugin(desc, sig)
        self.conn.execute('DELETE FROM agent_deliveries')
        for r in rows:
            self.conn.execute('INSERT INTO agent_deliveries (host, fingerprint, counter, manifest, signature, plugins_json, updated_at) '
                              'VALUES (:h, :f, :c, :m, :s, :p, :t)', dict(zip('hfcmspt', r)))
        self.conn.execute("UPDATE agents SET manifest_sha = :s, mldsa_key = NULL WHERE host = 'nas'", {'s': sha_before})
        text = (self.host.root / 'var/lib/storageforge-agent/manifest/manifest.json').read_bytes()
        lost = {'sha': hashlib.sha256(text).hexdigest(), 'counter': json.loads(text)['counter'], 'text': text}
        self.assertNotEqual(lost['sha'], sha_before)
        self.assertEqual(sfagent.get(self.conn, 'nas')['counter'], lost['counter'], 'the counter stays where that apply raised it')
        return lost

    def assert_set_aside(self, lost: dict, recorded: bool = True):
        d = self.host.root / 'var/lib/storageforge-agent/manifest'
        self.assertFalse((d / 'manifest.json').exists())
        self.assertEqual((d / sfagent.SET_ASIDE).read_bytes(), lost['text'])
        self.assertEqual(list((self.host.root / 'var/lib/storageforge-agent/state/plugins').iterdir()), [], 'its plugins\' files went with it')
        if not recorded:
            return
        row = sfagent.get(self.conn, 'nas')
        self.assertIsNone(row['manifest_sha'], 'enrolled, and no manifest in force')
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM agent_deliveries WHERE host = 'nas'"), 0, 'nothing for the receiver to hand out')

    def audited(self, outcome: str) -> dict:
        return json.loads(self.conn.scalar("SELECT detail_json FROM audit_log WHERE action = 'agent.setup-again' AND outcome = :o "
                                           "ORDER BY audit_id DESC LIMIT 1", {'o': outcome}))


@unittest.skipUnless(shutil.which('cargo'), 'needs cargo to build the agent (CI builds it)')
class UpgradeFrom0611(LostAnswer, test_agent.Base):
    """The real storageforge-agentctl and agent of this tree, on a host put in the state v0.6.11 left: apply is refused before it
    sends anything, Set up again (through deploy access, or from the line of a setup run by hand) pins both ML-DSA-87 keys and keeps
    the agent's identity, and an answer with no mldsa_public is said, never a plain success."""

    def setUp(self):
        super().setUp()
        self.old, self.sent = False, []
        inner_send, inner_run = sfagent._send, deploy.run

        def send(v, conn, name, req, timeout, log=None):
            self.sent.append(req)
            rc, out, err = inner_send(v, conn, name, req, timeout, log=log)
            if self.old and out.strip():
                # the program of v0.6.11 never wrote the field: its answer is the same with it gone
                reply = json.loads(out.decode().splitlines()[-1])
                reply.pop('mldsa_public', None)
                out = json.dumps(reply).encode() + b'\n'
            return rc, out, err

        def run(db, host, script, *args, **kw):
            got = inner_run(db, host, script, *args, **kw)
            if kw.get('ref') == 'setup' and got['status'] == 'ok':
                self.old = False          # the setup installed this tree's storageforge-agentctl
            return got
        for target, name, fn in ((sfagent, '_send', send), (deploy, 'run', run)):
            p = mock.patch.object(target, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def signers(self) -> Path:
        return self.host.root / 'etc/storageforge-agent/controller_signers'

    def agent_pq_line(self) -> str:
        return (self.host.root / 'var/lib/storageforge-agent/state/agent_key.pub').read_text().splitlines()[1]

    def manifest_files(self) -> tuple[bytes, str]:
        d = self.host.root / 'var/lib/storageforge-agent/manifest'
        return (d / 'manifest.json').read_bytes(), (d / 'manifest.json.sig').read_text()

    def v0611(self) -> dict:
        """Installed as v0.6.11 installed it: no twin anywhere, so controller_signers holds the Ed25519 line alone and the manifest in force
        is signed with Ed25519 alone (that controller had no refusal of an apply either)."""
        with as_v0611():
            self.install()
        self.assertEqual(self.signers().read_text(), sfagent.signers_line(self.keys()[0]) + '\n')
        self.assertIsNone(pqsign.split(self.manifest_files()[1]).pq, 'the manifest in force carries no ML-DSA block')
        self.conn.execute("DELETE FROM pq_verifiers WHERE kind = 'agent' AND host = 'nas'")
        self.conn.execute("UPDATE agents SET mldsa_key = NULL, mldsa_pending = NULL WHERE host = 'nas'")
        self.old = True
        return sfagent.get(self.conn, 'nas')

    def assert_in_force_signed_both_ways(self, before: bytes):
        text, sig = self.manifest_files()
        self.assertEqual(text, before, 'the same manifest, signed again: not a new one')
        self.assertIsNotNone(pqsign.split(sig).pq, 'the manifest in force carries the ML-DSA block the new signers need')

    def assert_post_quantum_both_ways(self, before: dict):
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual((row['public_key'], row['fingerprint'], row['enrolled_at']), (before['public_key'], before['fingerprint'], before['enrolled_at']),
                         'the same agent: nothing enrolled again')
        self.assertEqual(row['mldsa_key'], pqsign.public_b64(self.agent_pq_line()), 'the key the agent made, pinned')
        pinned = pqsign.pinned(self.conn, 'agent', 'nas')
        self.assertEqual((pinned['mode'], pinned['mldsa_sha256']), ('required', pqsign.sha256_hex(self.pq_key())))
        self.assertEqual(self.signers().read_text(), sfagent.signers_text(self.keys()[0], self.pq_key()) + '\n')
        self.assertEqual(self.host.agentctl().read_bytes(), self.program, 'this tree\'s storageforge-agentctl')
        self.assertEqual(sfagent.pq_flagged(self.conn), [])
        self.assertNotIn('nas', agentwatch.batch_signatures(self.conn))
        inv = inventory(self.conn)
        self.assertEqual(inv['verifier:agent:nas']['status'], 'hybrid')
        self.assertNotIn('agent-batch-signatures:nas', inv)
        self.assertEqual([a for a in self.audit() if a[0] == 'agent.enroll'], [('agent.enroll', 'ok')], 'enrolled once, at the install')

    def test_apply_is_refused_before_it_sends_anything_and_the_rest_still_works(self):
        before = self.v0611()
        self.assertTrue(sfagent.view(self.conn)[0]['setup_again'])
        sent = len(self.sent)
        with self.assertRaises(sfagent.AgentError) as cm:
            sfagent.apply(self.db, 'nas', [], actor='test')
        self.assertEqual(cm.exception.code, 'setup-again')
        self.assertIn('Set up again', str(cm.exception))
        self.assertIn('storageforge-index agent setup-again nas', str(cm.exception))
        self.assertEqual(len(self.sent), sent, 'no request reached the host')
        self.assertEqual(sfagent.get(self.conn, 'nas')['counter'], before['counter'], 'no manifest signed')
        got = sfagent.lifecycle(self.db, 'nas', 'status', 'test')
        self.assertTrue(got['running'] and got['key_matches'], got)
        self.assertEqual(sfagent.lifecycle(self.db, 'nas', 'stop', 'test')['state'], 'stopped')
        self.assertEqual(sfagent.lifecycle(self.db, 'nas', 'start', 'test')['state'], 'running')

    def test_set_up_again_through_deploy_access_pins_both_keys_and_keeps_the_identity(self):
        before = self.v0611()
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual((got['state'], got['mldsa'], got['warning']), ('running', 'pinned-now', None), got)
        self.assertEqual(got['controller_mldsa'], pqsign.sha256_hex(self.pq_key()))
        self.assert_post_quantum_both_ways(before)
        self.assertEqual(self.setups[-1][0], 'setup')
        self.assertIn(('agent.setup-again', 'ok'), self.audit())
        detail = json.loads(self.conn.scalar("SELECT detail_json FROM audit_log WHERE action = 'agent.setup-again'"))
        self.assertEqual((detail['how'], detail['controller_mldsa'], detail['mldsa']), ('deploy', got['controller_mldsa'], 'pinned-now'))
        self.assertEqual(sfagent.get(self.conn, 'nas')['detail'], '')
        self.assertEqual(sfagent.apply(self.db, 'nas', [], actor='test')['mldsa'], 'pinned', 'Plugins can be saved again')

    def test_a_stopped_agent_is_set_up_again_stays_stopped_and_the_advice_works(self):
        docker_that_inspects(self, self.out / 'storageforge-agent')
        before = self.v0611()
        manifest = self.manifest_files()[0]
        sfagent.lifecycle(self.db, 'nas', 'stop', 'test')
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual(got['state'], 'stopped')
        self.assertIn('start it, then save its Plugins', got['warning'])
        self.assertEqual(pqsign.pinned(self.conn, 'agent', 'nas')['mode'], 'required')
        self.assert_in_force_signed_both_ways(manifest)
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual((row['state'], row['fingerprint']), ('stopped', before['fingerprint']))
        self.assertEqual(row['detail'], 'set up again: ' + got['warning'], 'the warning stays on its line, where the page reads it')
        self.assertFalse(sfagent.lifecycle(self.db, 'nas', 'status', 'test')['running'])
        # what the warning says, step by step: the check finds nothing to wipe it for, it starts, and its Plugins pin the agent's key
        checked = agentguard.check(self.db, 'nas', 'test')
        self.assertTrue(checked['checked'] and checked['clean'], checked)
        self.assertEqual(sfagent.lifecycle(self.db, 'nas', 'start', 'test')['state'], 'running')
        self.assertEqual(sfagent.apply(self.db, 'nas', [], actor='test')['mldsa'], 'pinned-now')
        self.assert_post_quantum_both_ways(before)

    def test_an_apply_that_fails_after_the_setup_leaves_an_agent_the_next_check_keeps(self):
        """The image signature not updated yet, say: the agent keeps running on the manifest in force, signed again, and the background
        check (agentguard.tick) finds nothing to wipe it for. Saving its Plugins once that is put right finishes the job."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        before = self.v0611()
        manifest = self.manifest_files()[0]
        inner = sfagent.apply
        with mock.patch.object(sfagent, 'apply', side_effect=sfagent.AgentError('stand-in: the image signature did not verify', 'image')):
            with self.assertRaisesRegex(sfagent.AgentError, 'not applied again: stand-in: .*Save its Plugins'):
                sfagent.setup_again(self.db, 'nas', 'test')
        self.assert_in_force_signed_both_ways(manifest)
        self.assertEqual(self.audited('failed')['resigned'], {'sha256': hashlib.sha256(manifest).hexdigest(), 'counter': json.loads(manifest)['counter']})
        self.conn.execute("UPDATE agents SET checked_at = NULL WHERE host = 'nas'")
        self.assertEqual(agentguard.due(self.conn), ['nas'])
        self.assertEqual(agentguard.tick(self.db), 1)
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual(row['state'], 'running', row['detail'])
        self.assertTrue(json.loads(row['check_json'])['clean'], row['check_json'])
        self.assertEqual(sfagent.lifecycle(self.db, 'nas', 'restart', 'test')['state'], 'running')
        self.assertEqual(inner(self.db, 'nas', [], actor='test')['mldsa'], 'pinned-now')
        self.assert_post_quantum_both_ways(before)

    def test_a_host_that_pinned_another_controller_is_refused_with_the_setups_words(self):
        before = self.v0611()
        self.signers().write_text('controller namespaces="storageforge-agentctl,storageforge-agent-manifest" ssh-ed25519 AAAAanother\n')
        with self.assertRaisesRegex(sfagent.AgentError, 'another controller pinned') as cm:
            sfagent.setup_again(self.db, 'nas', 'test')
        # the setup's words name an accept Set up again never gives: what works is said after them
        self.assertIn('Set up again never takes another controller\'s key: remove the agent, then install it again with the new key accepted',
                      str(cm.exception))
        self.assertIn('storageforge-index agent remove nas, then storageforge-index agent install nas --accept-new-key', str(cm.exception),
                      'the commands name the host, as every other piece of advice does')
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual((row['state'], row['fingerprint']), ('running', before['fingerprint']), 'still enrolled, as it was')
        self.assertTrue(row['detail'].startswith('set up again:'), row['detail'])
        self.assertIsNone(pqsign.pinned(self.conn, 'agent', 'nas'), 'nothing recorded')
        self.assertIn('ACCEPT=no', self.setups[-1][1], 'never accepts a new key')
        self.assertIn(('agent.setup-again', 'failed'), self.audit())

    def test_a_plugin_left_out_is_said_on_the_agents_line(self):
        """The web's set-up-again job has no answer the page reads: what it says is kept on the agent's line."""
        self.v0611()
        with mock.patch.object(sfagent, 'again_plugins', return_value=([], ['disks'])):
            got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual(got['mldsa'], 'pinned-now')
        self.assertIn('no plugin disks any more: it was left out', got['warning'])
        self.assertEqual(sfagent.get(self.conn, 'nas')['detail'], 'set up again: ' + got['warning'])
        sfagent.apply(self.db, 'nas', [], actor='test')
        self.assertEqual(sfagent.get(self.conn, 'nas')['detail'], '', 'the next apply clears it')

    def test_the_setup_decides_by_the_digest_and_says_so(self):
        """Signed again only beside the very bytes it was made for; any other manifest set aside, with the files of the plugins it names,
        and what no plugin names left for the check to find; none when there is none. One line says which, and the adopt line too."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        self.install()
        desc, sig, kind = self.plugin('probe')
        sfagent.apply(self.db, 'nas', [(desc, sig, kind)], actor='test')
        sfagent.lifecycle(self.db, 'nas', 'stop', 'test')      # its agent would wipe itself for the stray file put there below
        self.put_plugin(desc, sig)
        plugins = self.host.root / 'var/lib/storageforge-agent/state/plugins'
        (plugins / 'other.plugin').write_text('no plugin of the manifest names it')
        text, _sig = self.manifest_files()
        sha, counter = hashlib.sha256(text).hexdigest(), json.loads(text)['counter']
        with vault.Vault(self.db, self.conn, test_agent.SECRET).unlock() as v:
            resigned = sfagent.resigned_in_force(v, self.conn, 'nas')
        self.assertEqual((resigned['sha'], resigned['counter']), (sha, counter))
        signing, login = self.keys()

        def setup(in_force):
            p = self.host.run_setup(sfagent.setup_script(signing, login, self.program, mldsa_pub=self.pq_key(), in_force=in_force), self.program)
            self.assertEqual(p.returncode, 0, p.stderr.decode())
            out = p.stdout.decode()
            return out, sfagent.setup_outcome(out), sfagent.adopt_outcome(out.splitlines()[-1])

        out, said, adopt = setup((sha, resigned['signature']))
        self.assertIn(f'storageforge-agent-manifest: signed-again {sha}\n', out)
        self.assertTrue(out.splitlines()[-1].endswith(f' manifest=signed-again:{sha}'), out)
        self.assertEqual(said, {'outcome': 'signed-again', 'sha256': sha, 'counter': None})
        self.assertEqual(adopt, said)
        self.assertEqual(self.manifest_files(), (text, resigned['signature']))

        out, said, adopt = setup(('0' * 64, 'not this one'))
        self.assertEqual(said, {'outcome': 'set-aside', 'sha256': sha, 'counter': counter})
        self.assertEqual(adopt, said)
        self.assertTrue(out.splitlines()[-1].endswith(f' manifest=set-aside:{sha}:{counter}'), out)
        d = self.host.root / 'var/lib/storageforge-agent/manifest'
        self.assertFalse((d / 'manifest.json').exists() or (d / 'manifest.json.sig').exists(), 'no manifest in force')
        self.assertEqual(((d / sfagent.SET_ASIDE).read_bytes(), (d / (sfagent.SET_ASIDE + '.sig')).read_text()), (text, resigned['signature']),
                         'kept for the record, under names nothing reads')
        self.assertEqual(sorted(f.name for f in plugins.iterdir()), ['other.plugin'], 'the files of the plugins it named go; anything else stays')
        (plugins / 'other.plugin').unlink()
        code, report = self.agent_check()
        self.assertEqual((code, report['tamper'], report['problems'], report['counter']), (0, [], [], None), report)
        self.assertEqual(self.ask('check')[1]['findings'], [], 'the check from outside finds nothing to wipe')

        out, said, adopt = setup(('0' * 64, 'not this one'))
        self.assertEqual((said, adopt), ({'outcome': 'none', 'sha256': None, 'counter': None},) * 2)
        self.assertIn('storageforge-agent-manifest: none\n', out)

    def test_something_there_that_is_not_a_plain_file_is_refused_before_anything_changes(self):
        self.install()
        d = self.host.root / 'var/lib/storageforge-agent/manifest'
        (d / 'manifest.json').unlink()
        (d / 'manifest.json').symlink_to('/etc/passwd')
        signers = self.signers().read_text()
        signing, login = self.keys()
        p = self.host.run_setup(sfagent.setup_script(signing, login, self.program, mldsa_pub=self.pq_key()), self.program)
        self.assertEqual(p.returncode, 8, p.stdout.decode())
        self.assertIn('manifest.json is not a plain file', p.stderr.decode())
        self.assertEqual(self.signers().read_text(), signers)
        self.assertTrue((d / 'manifest.json').is_symlink())

    def test_a_lost_apply_answer_on_a_running_agent_is_set_aside_and_its_own_apply_replaces_it(self):
        docker_that_inspects(self, self.out / 'storageforge-agent')
        before = self.v0611()
        lost = self.lost_answer()
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'], 'it passed the check before Set up again')
        got = sfagent.setup_again(self.db, 'nas', 'test')
        manifest = {'outcome': 'set-aside', 'sha256': lost['sha'], 'counter': lost['counter']}
        self.assertEqual((got['state'], got['mldsa'], got['manifest']), ('running', 'pinned-now', manifest), got)
        self.assertIn(f'nas ran a manifest {NO_COPY} (sha256 {lost["sha"]}, counter {lost["counter"]}; {NO_COPY_CAUSE}), so the setup set it '
                      'aside', got['warning'])
        self.assertIn(f'put manifest {lost["counter"] + 1} in its place', got['warning'])
        self.assertEqual(sfagent.get(self.conn, 'nas')['detail'], 'set up again: ' + got['warning'])
        self.assert_post_quantum_both_ways(before)
        d = self.host.root / 'var/lib/storageforge-agent/manifest'
        self.assertEqual((d / sfagent.SET_ASIDE).read_bytes(), lost['text'], 'kept for the record')
        self.assertEqual(json.loads((d / 'manifest.json').read_bytes())['counter'], lost['counter'] + 1, 'the apply\'s, taken: above the one set aside')
        detail = self.audited('ok')
        self.assertEqual((detail['manifest'], detail['resigned']['counter']), (manifest, lost['counter'] - 1), 'what was set aside, and what was signed again')
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def test_a_lost_apply_answer_under_this_release_is_set_aside_at_a_later_set_up_again_and_said_as_such(self):
        """This release's apply puts the delivery back when its answer never comes back, as v0.6.11's did, so a later Set up again (the
        way a newer storageforge-agentctl is put in place) meets a manifest this controller holds no copy of. It is set aside and replaced,
        and the line gives that cause without laying it at the earlier release's door."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        self.v0611()
        self.assertEqual(sfagent.setup_again(self.db, 'nas', 'test')['mldsa'], 'pinned-now', 'on this release\'s programs, signed both ways')
        held = self.conn.scalar("SELECT manifest FROM agent_deliveries WHERE host = 'nas'")
        real = sfagent.call

        def answer_lost(*args, **kw):
            real(*args, **kw)
            raise sfagent.AgentError('stand-in: the host took it, and its answer never came back')
        desc, sig, kind = self.plugin('probe')
        with mock.patch.object(sfagent, 'call', answer_lost), self.assertRaises(sfagent.AgentError):
            sfagent.apply(self.db, 'nas', [(desc, sig, kind)], actor='test')
        self.put_plugin(desc, sig)
        self.assertEqual(self.conn.scalar("SELECT manifest FROM agent_deliveries WHERE host = 'nas'"), held, 'this release put its delivery back')
        text = self.manifest_files()[0]
        lost = {'sha': hashlib.sha256(text).hexdigest(), 'counter': json.loads(text)['counter']}
        self.assertNotEqual(lost['sha'], hashlib.sha256(held.encode()).hexdigest(), 'the host took the manifest whose answer was lost')
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual(got['manifest'], {'outcome': 'set-aside', 'sha256': lost['sha'], 'counter': lost['counter']})
        self.assertIn(f'nas ran a manifest {NO_COPY} (sha256 {lost["sha"]}, counter {lost["counter"]}; {NO_COPY_CAUSE}), so the setup set it '
                      'aside', got['warning'])
        self.assertNotIn('earlier release', got['warning'])
        self.assertIn(f'put manifest {lost["counter"] + 1} in its place', got['warning'])
        self.assertEqual(json.loads(self.manifest_files()[0])['counter'], lost['counter'] + 1, 'the apply\'s, taken: above the one set aside')
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def test_a_lost_apply_answer_whose_apply_fails_after_the_setup_leaves_an_agent_that_runs_nothing_and_is_kept(self):
        docker_that_inspects(self, self.out / 'storageforge-agent')
        before = self.v0611()
        lost = self.lost_answer()
        inner = sfagent.apply
        with mock.patch.object(sfagent, 'apply', side_effect=sfagent.AgentError('stand-in: the image signature did not verify', 'image')):
            with self.assertRaises(sfagent.AgentError) as cm:
                sfagent.setup_again(self.db, 'nas', 'test')
        said = str(cm.exception)
        for words in (f'(sha256 {lost["sha"]}, counter {lost["counter"]}', 'set it aside', 'runs nothing until its Plugins are saved',
                      'Applying its plugins again failed: stand-in', 'Save its Plugins to put a manifest in place'):
            self.assertIn(words, said)
        self.assert_set_aside(lost)
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual(row['detail'], f'set up again: {said}', 'said on its line')
        self.assertEqual(self.audited('failed')['manifest'], {'outcome': 'set-aside', 'sha256': lost['sha'], 'counter': lost['counter']})
        # the agent's own check and the one from outside find nothing to wipe it for, and the background check keeps it
        self.assertEqual(self.agent_check()[1]['tamper'], [])
        self.conn.execute("UPDATE agents SET checked_at = NULL WHERE host = 'nas'")
        self.assertEqual(agentguard.due(self.conn), ['nas'])
        self.assertEqual(agentguard.tick(self.db), 1)
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual(row['state'], 'running', row['detail'])
        self.assertTrue(json.loads(row['check_json'])['clean'], row['check_json'])
        # the host still holds the counter of the manifest set aside; the next apply is signed above it, and taken
        self.assertEqual(sfagent.lifecycle(self.db, 'nas', 'status', 'test')['counter'], lost['counter'])
        got = inner(self.db, 'nas', [self.plugin('probe')], actor='test')
        self.assertEqual(got['mldsa'], 'pinned-now')
        self.assertGreater(got['counter'], lost['counter'])
        self.assertEqual(sfagent.lifecycle(self.db, 'nas', 'status', 'test')['counter'], got['counter'])
        self.assert_post_quantum_both_ways(before)

    def test_a_lost_apply_answer_on_a_stopped_agent_starts_with_nothing_and_then_takes_its_plugins(self):
        docker_that_inspects(self, self.out / 'storageforge-agent')
        before = self.v0611()
        lost = self.lost_answer()
        sfagent.lifecycle(self.db, 'nas', 'stop', 'test')
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual((got['state'], got['manifest']['outcome']), ('stopped', 'set-aside'))
        self.assertIn(f'counter {lost["counter"]}', got['warning'])
        self.assertIn('It is stopped, so nothing was applied: save its Plugins, which puts a manifest in place and starts it', got['warning'])
        self.assertNotIn('both ways', got['warning'])
        self.assertNotIn('start it', got['warning'], 'with no manifest in place starting it is no step forward')
        self.assert_set_aside(lost)
        self.assertEqual(sfagent.get(self.conn, 'nas')['detail'], 'set up again: ' + got['warning'])
        checked = agentguard.check(self.db, 'nas', 'test')
        self.assertTrue(checked['checked'] and checked['clean'], checked)
        started = sfagent.lifecycle(self.db, 'nas', 'start', 'test')
        self.assertEqual(started['state'], 'running')
        self.assertIn('has no manifest, so it runs nothing until its Plugins are saved', started['warning'])
        self.assertEqual(self.agent_check()[1]['tamper'], [])
        checked = agentguard.check(self.db, 'nas', 'test')
        self.assertTrue(checked['checked'] and checked['clean'], checked)
        got = sfagent.apply(self.db, 'nas', [self.plugin('probe')], actor='test')
        self.assertEqual(got['mldsa'], 'pinned-now')
        self.assertGreater(got['counter'], lost['counter'])
        self.assert_post_quantum_both_ways(before)
        self.assertNotIn('warning', sfagent.lifecycle(self.db, 'nas', 'restart', 'test'), 'a manifest is in force again')

    def test_a_lost_apply_answer_on_a_stopped_agent_takes_its_plugins_as_its_line_says(self):
        """The line names one step, saving its Plugins, and nothing about starting it: that one step puts a manifest in place and starts
        the agent, signed above the counter the host holds of the manifest set aside."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        before = self.v0611()
        lost = self.lost_answer()
        sfagent.lifecycle(self.db, 'nas', 'stop', 'test')
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertTrue(got['warning'].endswith('It is stopped, so nothing was applied: save its Plugins, which puts a manifest in place and starts it'),
                        got['warning'])
        self.assertFalse(sfagent.lifecycle(self.db, 'nas', 'status', 'test')['running'])
        listed = {a['host']: a for a in sfagent.view(self.conn)}['nas']
        self.assertEqual((listed['state'], listed['manifest_sha']), ('stopped', None), 'what Keys → Agents reads to offer its Plugins (Page)')
        got = sfagent.apply(self.db, 'nas', [self.plugin('probe')], actor='test')
        self.assertEqual((got['state'], got['mldsa']), ('running', 'pinned-now'), got)
        self.assertGreater(got['counter'], lost['counter'])
        status = sfagent.lifecycle(self.db, 'nas', 'status', 'test')
        self.assertTrue(status['running'] and status['key_matches'], status)
        self.assertEqual(status['counter'], got['counter'], 'taken')
        self.assertEqual(self.agent_check()[1]['tamper'], [])
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])
        self.assert_post_quantum_both_ways(before)
        self.assertEqual(sfagent.get(self.conn, 'nas')['detail'], '', 'what was to be done is done')

    def v0611_running_probe(self) -> dict:
        """v0.6.11's install whose manifest N names the release plugin probe, as an apply of that controller left it: the plugin is in
        the release folder, its files on the host."""
        before = self.v0611()
        desc, sig, _kind = self.plugin('probe')
        d = self.tmp / 'agentdir/plugins' / sfagent.host_arch(self.conn, 'nas')
        d.mkdir(parents=True, exist_ok=True)
        (d / 'probe.plugin.json').write_bytes(desc)
        (d / 'probe.plugin.sig').write_text(sig)
        with as_v0611():
            sfagent.apply(self.db, 'nas', [sfagent.release_plugin(sfagent.host_arch(self.conn, 'nas'), 'probe')], actor='test')
        self.put_plugin(desc, sig)
        self.conn.execute("UPDATE agents SET mldsa_key = NULL WHERE host = 'nas'")
        self.assertEqual(sfagent.plugins_of(self.conn, 'nas'), ['probe'])
        return before

    def test_a_manifest_set_aside_whose_apply_failed_keeps_its_plugins_for_the_next_set_up_again(self):
        """The delivery was the controller's only record of what the agent ran. Set up again takes it away with the manifest it sets aside,
        and keeps the plugins on record until an apply lands: the next Set up again (the page's primary button, since the agent's key is
        still not pinned) applies them and says what was set aside, never a plain success on an agent that ran plugins before."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        before = self.v0611_running_probe()
        lost = self.lost_answer()
        with mock.patch.object(sfagent, 'apply', side_effect=sfagent.AgentError('stand-in: the image signature did not verify', 'image')):
            with self.assertRaises(sfagent.AgentError) as cm:
                sfagent.setup_again(self.db, 'nas', 'test')
        self.assertIn('(the plugins this controller last applied there: probe)', str(cm.exception))
        self.assert_set_aside(lost)
        self.assertEqual(agentwatch.plugins_by_host(self.conn, 'nas'), {}, 'the agent runs none of them: nothing is expected of them meanwhile')
        self.assertEqual(sfagent.plugins_of(self.conn, 'nas'), ['probe'], 'the record of what it ran is kept')
        listed = {a['host']: a for a in sfagent.view(self.conn)}['nas']
        self.assertEqual((listed['plugins'], listed['mldsa_key'], listed['manifest_sha']), (['probe'], None, None))
        self.assertEqual(listed['manifest_aside'], {'outcome': 'set-aside', 'sha256': lost['sha'], 'counter': lost['counter'], 'plugins': ['probe']})
        self.assertEqual(self.audited('failed')['manifest']['outcome'], 'set-aside')
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual((got['state'], got['mldsa'], got['manifest']['outcome'], got['plugins']), ('running', 'pinned-now', 'none', ['probe']), got)
        m = json.loads(self.manifest_files()[0])
        self.assertEqual([e['name'] for e in m['plugins']], ['probe'], 'the plugins it ran, applied again')
        self.assertGreater(m['counter'], lost['counter'])
        self.assertIn(f'nas still holds no manifest: an earlier Set up again set aside the one it ran (sha256 {lost["sha"]}, counter {lost["counter"]}; '
                      f'{sfagent.SET_ASIDE} on the host), and no apply has put one in its place since', got['warning'])
        self.assertIn(f'put manifest {m["counter"]} in its place, with the plugins this controller held on record (probe): look at its Plugins', got['warning'])
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual(row['detail'], 'set up again: ' + got['warning'])
        self.assertIsNone(row['manifest_aside'], 'a manifest is in place: nothing set aside stands')
        detail = self.audited('ok')
        self.assertEqual((detail['plugins'], detail['aside'], detail['manifest']['outcome']), (['probe'], None, 'none'))
        self.assert_post_quantum_both_ways(before)
        self.assertEqual(sfagent.plugins_of(self.conn, 'nas'), ['probe'], 'from its delivery again')

    def test_a_stopped_agent_whose_manifest_was_set_aside_is_offered_the_plugins_its_line_names(self):
        """Keys → Agents, from the listing view() really gives: the Plugins of a stopped agent whose manifest was set aside are open, ticked
        with the plugins its line names, and saving them as they are applies them. A second Set up again meanwhile still names them."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        before = self.v0611_running_probe()
        lost = self.lost_answer()
        sfagent.lifecycle(self.db, 'nas', 'stop', 'test')
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertIn('(the plugins this controller last applied there: probe). It is stopped, so nothing was applied: save its Plugins', got['warning'])
        listing = {'body': json.loads(json.dumps({'agents': sfagent.view(self.conn), 'plugins': sfagent.release_plugins()}))}
        routes = {'GET /api/agents': listing,
                  'POST /api/agents/nas/plugins': {'body': {'host': 'nas', 'state': 'running', 'counter': lost['counter'] + 1, 'mldsa': 'pinned-now'}}}
        script = ("await loadAgents(); const go = T.hostButtons('nas').filter((b) => b.textContent === 'Run these plugins'); const d = go[0].parent.parent;"
                  "const seen = {forms: go.length, open: d.open, text: d.textContent,"
                  " ticked: d.all((e) => e.tagName === 'INPUT').filter((b) => b.checked).map((b) => b.value)};"
                  "await T.submit(d.all((e) => e.tagName === 'FORM')[0]); return seen;")
        page = test_wave_agent.run_page(self, script, routes)
        seen = page['result']
        self.assertEqual((seen['forms'], seen['open'], seen['ticked']), (1, True, ['probe']), seen)
        self.assertIn('Ticked: the plugins this controller last applied there (probe)', seen['text'])
        posts = [r for r in page['requests'] if r['method'] == 'POST']
        self.assertEqual([(r['path'], r['body']) for r in posts], [('/api/agents/nas/plugins', {'plugins': ['probe']})], 'saved as they are')
        again = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual((again['state'], again['manifest']['outcome']), ('stopped', 'none'))
        self.assertIn('nas still holds no manifest: an earlier Set up again set aside the one it ran', again['warning'])
        self.assertIn('(the plugins this controller last applied there: probe)', again['warning'])
        self.assertNotIn('start it', again['warning'])
        self.assertEqual(sfagent.get(self.conn, 'nas')['detail'], 'set up again: ' + again['warning'])
        # what the page posts, applied: a manifest in place, signed above the one set aside, and the record is the delivery's again
        got = sfagent.apply(self.db, 'nas', [sfagent.release_plugin(sfagent.host_arch(self.conn, 'nas'), 'probe')], actor='test')
        self.assertGreater(got['counter'], lost['counter'])
        self.assertIsNone(sfagent.get(self.conn, 'nas')['manifest_aside'])
        self.assertEqual((sfagent.plugins_of(self.conn, 'nas'), agentwatch.plugins_by_host(self.conn, 'nas')), (['probe'], {'nas': ['probe']}))
        self.assert_post_quantum_both_ways(before)

    def no_manifest_on_the_host(self, recorded: bool):
        """No manifest on the host. recorded=False: as a v0.6.11 install whose first apply failed leaves it (its except path put the
        delivery back to none, and manifest_sha was never written); True: the controller recorded one the host no longer holds."""
        d = self.host.root / 'var/lib/storageforge-agent/manifest'
        (d / 'manifest.json').unlink()
        (d / 'manifest.json.sig').unlink()
        if not recorded:
            self.conn.execute("DELETE FROM agent_deliveries WHERE host = 'nas'")
            self.conn.execute("UPDATE agents SET manifest_sha = NULL WHERE host = 'nas'")

    def test_none_where_none_was_recorded_either_is_set_up_again_with_no_word_more(self):
        docker_that_inspects(self, self.out / 'storageforge-agent')
        before = self.v0611()
        self.no_manifest_on_the_host(recorded=False)
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual((got['state'], got['mldsa'], got['warning']), ('running', 'pinned-now', None), got)
        self.assertEqual(got['manifest'], {'outcome': 'none', 'sha256': None, 'counter': None})
        self.assertIn('storageforge-agent-manifest: none\n', self.setups[-1][2].stdout.decode())
        self.assertEqual(sfagent.get(self.conn, 'nas')['detail'], '')
        self.assertEqual((self.audited('ok')['manifest'], self.audited('ok')['resigned']), (got['manifest'], None))
        self.assert_post_quantum_both_ways(before)
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def test_none_on_a_stopped_agent_is_said_with_the_one_step_that_puts_a_manifest_in_place(self):
        docker_that_inspects(self, self.out / 'storageforge-agent')
        self.v0611()
        sfagent.lifecycle(self.db, 'nas', 'stop', 'test')
        self.no_manifest_on_the_host(recorded=False)
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual(got['warning'], 'The agent is enrolled with no manifest and runs nothing until its Plugins are saved. It is stopped, so '
                                         'nothing was applied: save its Plugins, which puts a manifest in place and starts it')
        self.assertEqual(sfagent.get(self.conn, 'nas')['detail'], 'set up again: ' + got['warning'])
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])
        self.assertEqual(sfagent.apply(self.db, 'nas', [], actor='test')['mldsa'], 'pinned-now')

    def test_none_where_the_controller_recorded_a_manifest_says_the_host_holds_none(self):
        docker_that_inspects(self, self.out / 'storageforge-agent')
        self.v0611()
        sfagent.lifecycle(self.db, 'nas', 'stop', 'test')
        self.no_manifest_on_the_host(recorded=True)
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual(got['manifest']['outcome'], 'none')
        self.assertTrue(got['warning'].startswith('nas holds no manifest: the agent is enrolled with no manifest and runs nothing until its '
                                                  'Plugins are saved'), got['warning'])
        self.assertNotIn('start it', got['warning'])
        row = sfagent.get(self.conn, 'nas')
        self.assertIsNone(row['manifest_sha'], 'the records follow the host')
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM agent_deliveries WHERE host = 'nas'"), 0)
        self.assertIsNotNone(self.audited('ok')['resigned'], 'its copy was signed again for the setup, which found nothing to put it beside')
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def test_a_delivery_ahead_of_manifest_sha_is_signed_again_by_its_own_digest(self):
        """The controller stopped between save_delivery and the manifest_sha update of a v0.6.11 apply: agent_deliveries holds what
        the host runs. That copy is signed again, and the records follow the host."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        self.v0611()
        sha_before = sfagent.get(self.conn, 'nas')['manifest_sha']
        with as_v0611():
            sfagent.apply(self.db, 'nas', [], actor='test')
        self.conn.execute("UPDATE agents SET manifest_sha = :s, mldsa_key = NULL WHERE host = 'nas'", {'s': sha_before})
        self.old = True
        text = self.manifest_files()[0]
        sfagent.lifecycle(self.db, 'nas', 'stop', 'test')
        got = sfagent.setup_again(self.db, 'nas', 'test')
        sha = hashlib.sha256(text).hexdigest()
        self.assertEqual(got['manifest'], {'outcome': 'signed-again', 'sha256': sha, 'counter': json.loads(text)['counter']})
        self.assert_in_force_signed_both_ways(text)
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual(row['manifest_sha'], sha, 'the records follow the host')
        self.assertEqual(self.conn.scalar("SELECT signature FROM agent_deliveries WHERE host = 'nas'"), self.manifest_files()[1],
                         'the receiver hands out the signature the host has beside it')
        self.assertEqual(self.audited('ok')['resigned'], {'sha256': sha, 'counter': json.loads(text)['counter']})
        started = sfagent.lifecycle(self.db, 'nas', 'start', 'test')
        self.assertNotIn('warning', started)
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])
        self.assertEqual(sfagent.apply(self.db, 'nas', [], actor='test')['mldsa'], 'pinned-now')

    def test_a_copy_whose_stored_signature_does_not_verify_is_not_signed_again(self):
        """What agent_deliveries holds is signed again only when it is this controller's own signature over those bytes: a database
        that says otherwise gets no signature out of the controller, and the host's manifest is set aside."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        self.v0611()
        text = self.manifest_files()[0]
        other = sfagent.manifest(self.signer(), sfagent.get(self.conn, 'nas')['fingerprint'], test_agent.MACHINE, 9, test_agent.IMAGE, [])[1]
        self.conn.execute("UPDATE agent_deliveries SET signature = :s WHERE host = 'nas'", {'s': other})
        sfagent.lifecycle(self.db, 'nas', 'stop', 'test')
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual(got['manifest'], {'outcome': 'set-aside', 'sha256': hashlib.sha256(text).hexdigest(), 'counter': json.loads(text)['counter']})
        self.assertIn(f'ran a manifest {NOT_ITS_OWN} (sha256 {hashlib.sha256(text).hexdigest()}, counter {json.loads(text)["counter"]}; '
                      f'{NOT_ITS_OWN_CAUSE}), so the setup set it aside', got['warning'])
        self.assertNotIn('never came back', got['warning'], 'a lost answer leaves another manifest on the host, never the bytes held here')
        self.assertIsNone(self.audited('ok')['resigned'], 'nothing was signed again')
        self.assertIn("msha='' msig='' mout=", self.setups[-1][1], 'the setup carried no signature')
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def test_only_an_enrolled_agent_is_set_up_again(self):
        sfagent.switch(self.conn, 'nas', True, 'test')
        with self.assertRaisesRegex(sfagent.AgentError, 'no agent enrolled: Install'):
            sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual(self.setups, [])

    def monitoring(self) -> str:
        """The host made monitoring only, as agentmonitor.adopt leaves one: its SSH host key pinned for the agent."""
        key = base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + b'k' * 32).decode()
        (self.host.root / 'etc/ssh/ssh_host_ed25519_key.pub').write_text(f'ssh-ed25519 {key} root@nas\n')
        self.conn.execute("UPDATE agents SET mode = 'monitoring', host_key = :k WHERE host = 'nas'", {'k': f'ssh-ed25519 {key}'})
        return key

    def test_a_monitoring_only_host_is_set_up_again_from_the_line_its_setup_printed(self):
        before = self.v0611()
        key = self.monitoring()
        with self.assertRaisesRegex(sfagent.AgentError, 'monitoring only: run the setup on it by hand'):
            sfagent.setup_again(self.db, 'nas', 'test')
        manifest = self.manifest_files()[0]
        setup = agentmonitor.setup(self.db, 'nas', 'ana')
        # the download signed the manifest in force again, which is in the audit log with which manifest it was
        resign = self.conn.all("SELECT actor, outcome, detail_json FROM audit_log WHERE action = 'agent.manifest-resign'")
        self.assertEqual([(a, o) for a, o, _d in resign], [('ana', 'ok')])
        self.assertEqual(json.loads(resign[0][2]), {'how': 'setup-download', 'sha256': hashlib.sha256(manifest).hexdigest(), 'counter': json.loads(manifest)['counter']})
        p = self.host.run_setup(setup['script'], self.program)
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.assert_in_force_signed_both_ways(manifest)
        self.old = False
        line = p.stdout.decode().splitlines()[-1]
        self.assertTrue(line.startswith(f'storageforge-agent-adopt {test_agent.MACHINE} ssh-ed25519 {key} mldsa87='), line)
        self.assertTrue(line.endswith(f' manifest=signed-again:{hashlib.sha256(manifest).hexdigest()}'), line)
        for bad in (line.rpartition(' manifest=')[0], line + ' manifest=none', line.replace('manifest=signed-again:', 'manifest=signed-again:f'),
                    line.replace('manifest=signed-again:' + hashlib.sha256(manifest).hexdigest(), 'manifest=signed-again:' + 'f' * 64)):
            with self.assertRaisesRegex(sfagent.AgentError, 'nothing was recorded'):
                agentmonitor.adopt_again(self.db, 'nas', bad, 'test')
            self.assertIsNone(pqsign.pinned(self.conn, 'agent', 'nas'), 'a line that says no outcome the controller stands behind records nothing')
        for bad in (line.replace(test_agent.MACHINE, 'f' * 32), line.replace(key, base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + b'z' * 32).decode())):
            with self.assertRaisesRegex(agentmonitor.MonitoringError, 'another machine'):
                agentmonitor.adopt_again(self.db, 'nas', bad, 'test')
            self.assertIsNone(pqsign.pinned(self.conn, 'agent', 'nas'), 'nothing taken from another machine')
        self.assertEqual(self.audit().count(('agent.setup-again', 'denied')), 2)
        with self.assertRaisesRegex(agentmonitor.MonitoringError, 'already: to set it up again'):
            agentmonitor.adopt(self.db, 'nas', line, 'test')
        known = (Path(os.environ['STORAGEFORGE_DATA_DIR']) / 'known_hosts')
        known_before = known.read_bytes() if known.exists() else None
        got = agentmonitor.adopt_again(self.db, 'nas', line, 'test')
        self.assertEqual((got['mode'], got['mldsa'], got['warning']), ('monitoring', 'pinned-now', None), got)
        self.assert_post_quantum_both_ways(before)
        self.assertEqual(sfagent.get(self.conn, 'nas')['host_key'], f'ssh-ed25519 {key}', 'no other host key pinned')
        self.assertEqual(known.read_bytes() if known.exists() else None, known_before)
        detail = json.loads(self.conn.scalar("SELECT detail_json FROM audit_log WHERE action = 'agent.setup-again' AND outcome = 'ok'"))
        self.assertEqual((detail['how'], detail['manifest']['outcome']), ('adopt-line', 'signed-again'))

    def test_a_lost_apply_answer_on_a_monitoring_only_host_is_said_in_the_line_and_replaced(self):
        """The admin pastes only the adopt line, so it carries what became of the manifest: set aside, here, and the apply of adopting
        again replaces it."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        before = self.v0611()
        key = self.monitoring()
        lost = self.lost_answer()
        setup = agentmonitor.setup(self.db, 'nas', 'test')
        p = self.host.run_setup(setup['script'], self.program)
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.old = False
        line = p.stdout.decode().splitlines()[-1]
        self.assertTrue(line.endswith(f' manifest=set-aside:{lost["sha"]}:{lost["counter"]}'), line)
        self.assert_set_aside(lost, recorded=False)
        got = agentmonitor.adopt_again(self.db, 'nas', line, 'test')
        self.assertEqual((got['mode'], got['mldsa'], got['manifest']['outcome']), ('monitoring', 'pinned-now', 'set-aside'), got)
        self.assertIn(f'(sha256 {lost["sha"]}, counter {lost["counter"]}', got['warning'])
        self.assertIn('in its place', got['warning'])
        self.assert_post_quantum_both_ways(before)
        self.assertEqual(sfagent.get(self.conn, 'nas')['host_key'], f'ssh-ed25519 {key}')
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def test_a_stopped_monitoring_only_host_set_up_again_by_hand_has_its_delivery_signed_for_the_signers_it_pinned(self):
        """The controller keeps nothing of the signature the download made, and a stopped agent has no apply to follow: what the receiver
        hands the agent is signed again when the line is taken, over the same bytes, so the signers the host pinned take it."""
        self.v0611()
        self.monitoring()
        manifest = self.manifest_files()[0]
        sfagent.lifecycle(self.db, 'nas', 'stop', 'test')
        setup = agentmonitor.setup(self.db, 'nas', 'test')
        p = self.host.run_setup(setup['script'], self.program)
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.old = False
        got = agentmonitor.adopt_again(self.db, 'nas', p.stdout.decode().splitlines()[-1], 'test')
        sha = hashlib.sha256(manifest).hexdigest()
        self.assertEqual((got['state'], got['manifest']), ('stopped', {'outcome': 'signed-again', 'sha256': sha, 'counter': json.loads(manifest)['counter']}))
        text, signature = self.conn.all("SELECT manifest, signature FROM agent_deliveries WHERE host = 'nas'")[0]
        self.assertEqual(text.encode(), manifest, 'the same manifest')
        self.assertIsNotNone(pqsign.split(signature).pq)
        pqsign.verify(text.encode(), signature, self.signers().read_text(), sfagent.NS_MANIFEST, 'controller')
        self.assertEqual(self.audited('ok')['resigned'], {'sha256': sha, 'counter': json.loads(manifest)['counter']})

    def test_an_adopt_line_whose_apply_fails_names_what_the_controller_signed_again_in_the_audit_log(self):
        """Taking the line signed the controller's copy again and stored it for the receiver to hand out before the apply failed: the
        failed entry names that signature, as the deploy path's does."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        self.v0611()
        self.monitoring()
        manifest = self.manifest_files()[0]
        before = self.conn.scalar("SELECT signature FROM agent_deliveries WHERE host = 'nas'")
        setup = agentmonitor.setup(self.db, 'nas', 'test')
        p = self.host.run_setup(setup['script'], self.program)
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.old = False
        with mock.patch.object(sfagent, 'apply', side_effect=sfagent.AgentError('stand-in: the image signature did not verify', 'image')):
            with self.assertRaisesRegex(sfagent.AgentError, 'not applied again: stand-in'):
                agentmonitor.adopt_again(self.db, 'nas', p.stdout.decode().splitlines()[-1], 'test')
        stored = self.conn.scalar("SELECT signature FROM agent_deliveries WHERE host = 'nas'")
        self.assertNotEqual(stored, before)
        self.assertIsNotNone(pqsign.split(stored).pq, 'signed again, both ways, for the receiver to hand out')
        sha, counter = hashlib.sha256(manifest).hexdigest(), json.loads(manifest)['counter']
        detail = self.audited('failed')
        self.assertEqual((detail['how'], detail['manifest']), ('adopt-line', {'outcome': 'signed-again', 'sha256': sha, 'counter': counter}))
        self.assertEqual(detail['resigned'], {'sha256': sha, 'counter': counter})

    def test_a_setup_run_by_hand_after_an_apply_since_its_download_says_so(self):
        """The download signed again the manifest in force then; an apply since replaced it, so the setup sets the host's aside. It is
        this controller's own, and the line says so, and that the setup was written before it, rather than that it does not verify."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        self.install()
        self.monitoring()
        setup = agentmonitor.setup(self.db, 'nas', 'test')
        sfagent.apply(self.db, 'nas', [], actor='test')
        text = self.manifest_files()[0]
        sha, counter = hashlib.sha256(text).hexdigest(), json.loads(text)['counter']
        p = self.host.run_setup(setup['script'], self.program)
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        line = p.stdout.decode().splitlines()[-1]
        self.assertTrue(line.endswith(f' manifest=set-aside:{sha}:{counter}'), line)
        got = agentmonitor.adopt_again(self.db, 'nas', line, 'test')
        self.assertEqual(got['manifest'], {'outcome': 'set-aside', 'sha256': sha, 'counter': counter})
        self.assertIn(f'nas ran this controller\'s own manifest (sha256 {sha}, counter {counter}), but the setup run there by hand was written '
                      'before it was applied', got['warning'])
        self.assertNotIn('does not verify', got['warning'])
        self.assertIn(f'put manifest {counter + 1} in its place', got['warning'])
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def own_apply_fails(self, inner):
        """sfagent.apply, but the apply of its plugins that Set up again runs (actor test) fails, as a release whose image signature is not
        updated yet makes it fail; an apply beside it (actor other) goes through."""
        def apply(db, host, plugins, actor=None, **kw):
            if actor == 'test':
                raise sfagent.AgentError('stand-in: the image signature is not updated yet', 'image')
            return inner(db, host, plugins, actor=actor, **kw)
        return apply

    def beside(self, when: str, stop: bool = False, own_fails: bool = False) -> dict:
        """Set up again through deploy access with a real apply beside it (a Plugins save while it runs), which nothing serialises with
        it: 'before' lands on the host after the setup was made and before it looks there, 'after' once it has run. Returns the apply's
        answer ('beside'), and Set up again's answer ('got') or the error it raised ('error'); what the host ran before is self.first."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        self.install()          # this release's programs and the twin on record, so the apply beside it is taken either side of the setup
        self.first = self.manifest_files()[0]
        if stop:
            sfagent.lifecycle(self.db, 'nas', 'stop', 'test')
        inner_run, inner_apply, box = deploy.run, sfagent.apply, {}

        def run(db, host, script, *args, **kw):
            if kw.get('ref') == 'setup' and when == 'before':
                box['beside'] = inner_apply(self.db, 'nas', [], actor='other')
            got = inner_run(db, host, script, *args, **kw)
            if kw.get('ref') == 'setup' and when == 'after':
                box['beside'] = inner_apply(self.db, 'nas', [], actor='other')
            return got
        with mock.patch.object(deploy, 'run', run), mock.patch.object(sfagent, 'apply', self.own_apply_fails(inner_apply) if own_fails else inner_apply):
            try:
                box['got'] = sfagent.setup_again(self.db, 'nas', 'test')
            except sfagent.AgentError as exc:
                box['error'] = exc
        return box

    def test_an_apply_that_lands_before_the_setup_looks_is_said_as_such_never_as_a_copy_that_does_not_verify(self):
        """The setup was made from the copy before that apply, so it sets aside the apply's own manifest: the very bytes held here, a copy
        this controller vouches for. The line says an apply beside the setup changed the copy, not that the copy does not verify (a
        changed database row) nor that this controller holds none (a lost answer); its own apply then puts the next manifest in place."""
        box = self.beside('before')
        got, landed = box['got'], box['beside']
        manifest = {'outcome': 'set-aside', 'sha256': landed['manifest'], 'counter': landed['counter']}
        self.assertEqual(got['manifest'], manifest)
        self.assertIn(f'nas ran this controller\'s own manifest (sha256 {landed["manifest"]}, counter {landed["counter"]}), but {BESIDE_CAUSE}, '
                      f'so the setup set it aside ({sfagent.SET_ASIDE} on the host) rather than leave it behind signers that refuse it', got['warning'])
        for cause in (NOT_ITS_OWN, NOT_ITS_OWN_CAUSE, NO_COPY, NO_COPY_CAUSE, 'written before'):
            self.assertNotIn(cause, got['warning'])
        self.assertIn(f'put manifest {landed["counter"] + 1} in its place', got['warning'])
        text = self.manifest_files()[0]
        self.assertEqual(json.loads(text)['counter'], landed['counter'] + 1)
        self.assertEqual(sfagent.get(self.conn, 'nas')['manifest_sha'], hashlib.sha256(text).hexdigest(), 'the records follow the host')
        self.assertEqual(self.audited('ok')['manifest'], manifest)
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def test_an_apply_beside_set_up_again_of_a_stopped_agent_started_it_so_its_plugins_are_applied_again(self):
        """That apply starts a stopped agent: Set up again goes by its state once the setup has run, and applies its plugins, rather than
        say it is stopped and runs nothing."""
        box = self.beside('before', stop=True)
        got, landed = box['got'], box['beside']
        self.assertEqual(got['state'], 'running')
        self.assertIn(f'but {BESIDE_CAUSE}', got['warning'])
        self.assertNotIn('stopped', got['warning'])
        self.assertIn(f'put manifest {landed["counter"] + 1} in its place', got['warning'])
        self.assertEqual(json.loads(self.manifest_files()[0])['counter'], landed['counter'] + 1)
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def test_an_apply_that_lands_once_the_setup_signed_again_is_no_refusal_and_its_records_stand(self):
        """The setup signed again the copy it was handed, and the apply then put its own manifest in place: the setup is judged by the copy
        it was handed, so it is not refused as one that signed what it was not handed, and that apply's records stand (its own signature
        beside its own bytes), even where the apply of its plugins then fails."""
        box = self.beside('after', own_fails=True)
        landed, error = box['beside'], str(box['error'])
        self.assertIn('nas was set up again, and the controller\'s ML-DSA-87 key is pinned there now, but its plugins were not applied again: '
                      'stand-in', error)
        self.assertNotIn('not the copy', error)
        first = hashlib.sha256(self.first).hexdigest()
        detail = self.audited('failed')
        self.assertEqual(detail['manifest'], {'outcome': 'signed-again', 'sha256': first, 'counter': json.loads(self.first)['counter']})
        self.assertEqual(detail['resigned'], {'sha256': first, 'counter': json.loads(self.first)['counter']})
        text, sig = self.manifest_files()
        self.assertEqual((json.loads(text)['counter'], hashlib.sha256(text).hexdigest()), (landed['counter'], landed['manifest']))
        self.assertEqual(sfagent.get(self.conn, 'nas')['manifest_sha'], landed['manifest'], 'the records follow the host')
        self.assertEqual(self.conn.all("SELECT manifest, signature FROM agent_deliveries WHERE host = 'nas'"), [(text.decode(), sig)])
        self.assertIsNotNone(pqsign.pinned(self.conn, 'agent', 'nas'), 'what the setup pinned is recorded')
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def test_a_host_behind_the_copy_held_here_is_said_as_such_never_as_a_lost_answer(self):
        """An apply saved its delivery and never put it on the host, and nothing put the delivery back: the controller was stopped during
        it, as a kill leaves it (an apply still under way beside the setup leaves the same until it lands). The setup is handed that copy
        and sets aside the earlier manifest the host runs, which a lost answer never leaves, since it leaves the host ahead of the copy
        held here; the apply of its plugins then puts the next manifest in place."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        self.install()
        first = self.manifest_files()[0]

        class Killed(BaseException):
            pass
        with mock.patch.object(sfagent, 'call', side_effect=Killed), self.assertRaises(Killed):
            sfagent.apply(self.db, 'nas', [], actor='test')
        self.assertNotEqual(self.conn.scalar("SELECT manifest FROM agent_deliveries WHERE host = 'nas'").encode(), first, 'its delivery stays')
        got = sfagent.setup_again(self.db, 'nas', 'test')
        sha, counter = hashlib.sha256(first).hexdigest(), json.loads(first)['counter']
        self.assertEqual(got['manifest'], {'outcome': 'set-aside', 'sha256': sha, 'counter': counter})
        self.assertIn(f'nas ran a manifest {BEHIND} (sha256 {sha}, counter {counter}; {BEHIND_CAUSE.format(counter=counter + 1)}), so the setup '
                      'set it aside', got['warning'])
        for cause in (NO_COPY, NO_COPY_CAUSE, NOT_ITS_OWN, 'never came back'):
            self.assertNotIn(cause, got['warning'])
        self.assertIn(f'put manifest {counter + 2} in its place', got['warning'])
        self.assertEqual(json.loads(self.manifest_files()[0])['counter'], counter + 2)
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def test_a_setup_made_here_that_says_it_signed_again_another_copy_than_it_was_handed_is_refused_with_the_step_that_works(self):
        """Judged by the copy it was handed, a setup made through deploy access that names another is refused before anything is recorded,
        and told to be set up again, the step there, not to give a line, which only a setup run by hand prints."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        self.install()
        before = sfagent.get(self.conn, 'nas')
        inner = deploy.run

        def run(db, host, script, *args, **kw):
            got = inner(db, host, script, *args, **kw)
            return got | {'output': re.sub(r'(storageforge-agent-manifest: signed-again )[0-9a-f]{64}', r'\g<1>' + 'f' * 64, got['output'])}
        with mock.patch.object(deploy, 'run', run), self.assertRaises(sfagent.AgentError) as cm:
            sfagent.setup_again(self.db, 'nas', 'test')
        said = str(cm.exception)
        self.assertIn(f'nas: the setup said it signed again a manifest ({"f" * 64}) that is not the copy this controller handed it, so nothing was '
                      'recorded: set it up again (' + sfagent.SETUP_AGAIN_HOW.format(host='nas') + ')', said)
        self.assertNotIn('give its last line', said)
        self.assertEqual(sfagent.get(self.conn, 'nas')['manifest_sha'], before['manifest_sha'])
        self.assertEqual(self.audited('failed')['manifest']['sha256'], 'f' * 64)

    def test_an_apply_that_lands_once_the_setup_signed_again_is_followed_by_the_apply_of_its_plugins(self):
        box = self.beside('after')
        got, landed = box['got'], box['beside']
        first = hashlib.sha256(self.first).hexdigest()
        self.assertEqual(got['manifest'], {'outcome': 'signed-again', 'sha256': first, 'counter': json.loads(self.first)['counter']})
        self.assertIsNone(got['warning'])
        text, sig = self.manifest_files()
        self.assertEqual(json.loads(text)['counter'], landed['counter'] + 1)
        self.assertEqual(sfagent.get(self.conn, 'nas')['manifest_sha'], hashlib.sha256(text).hexdigest())
        self.assertEqual(self.conn.scalar("SELECT signature FROM agent_deliveries WHERE host = 'nas'"), sig)
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def under_way(self, then: str, own_fails: bool = False) -> dict:
        """An apply had saved its delivery, and not reached the host, when Set up again made the setup from it, so the setup was handed
        that copy and set aside the manifest before it. Once the setup has run, the apply lands (then='lands') or the host refuses it
        (then='refused'), which puts the delivery back. own_fails: the apply of its plugins that Set up again runs then fails. Returns
        the apply's answer or error ('beside'), and Set up again's answer ('got') or error ('error')."""
        docker_that_inspects(self, self.out / 'storageforge-agent')
        self.install()
        self.first = self.manifest_files()[0]
        inner_call, inner_run, inner_apply = sfagent.call, deploy.run, sfagent.apply
        saved, go, box = threading.Event(), threading.Event(), {}

        def call(db, host, op, **kw):
            if op == 'apply' and kw.get('actor') == 'other':
                saved.set()
                go.wait(60)
                if then == 'refused':
                    raise sfagent.AgentError('stand-in: the host refused it')
            return inner_call(db, host, op, **kw)

        def other():
            try:
                box['beside'] = inner_apply(self.db, 'nas', [], actor='other')
            except sfagent.AgentError as exc:
                box['beside'] = exc
        beside = threading.Thread(target=other)

        def run(db, host, script, *args, **kw):
            got = inner_run(db, host, script, *args, **kw)
            if kw.get('ref') == 'setup':
                go.set()
                beside.join(60)
            return got
        with mock.patch.object(sfagent, 'call', call), mock.patch.object(deploy, 'run', run), \
                mock.patch.object(sfagent, 'apply', self.own_apply_fails(inner_apply) if own_fails else inner_apply):
            beside.start()
            self.assertTrue(saved.wait(60))
            try:
                box['got'] = sfagent.setup_again(self.db, 'nas', 'test')
            except sfagent.AgentError as exc:
                box['error'] = exc
            go.set()
            beside.join(60)
        self.assertEqual((self.host.root / 'var/lib/storageforge-agent/manifest' / sfagent.SET_ASIDE).read_bytes(), self.first,
                         'the setup set the manifest before the apply aside')
        return box

    def test_an_apply_under_way_that_lands_once_the_setup_looked_leaves_its_records(self):
        """The host runs that apply's manifest, this controller's own: nothing is said of a manifest it holds no copy of, nothing is kept as
        set aside, and the apply of its plugins replaces it."""
        box = self.under_way('lands')
        got = box['got']
        self.assertEqual(got['manifest'], {'outcome': 'set-aside', 'sha256': hashlib.sha256(self.first).hexdigest(),
                                           'counter': json.loads(self.first)['counter']})
        self.assertIsNone(got['warning'], 'a manifest of this controller\'s own is in place, and nothing is to be done')
        text = self.manifest_files()[0]
        self.assertEqual(json.loads(text)['counter'], box['beside']['counter'] + 1)
        self.assertEqual(sfagent.get(self.conn, 'nas')['manifest_sha'], hashlib.sha256(text).hexdigest())
        self.assertIsNone(sfagent.get(self.conn, 'nas')['manifest_aside'])
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def test_an_apply_under_way_whose_own_apply_then_fails_leaves_the_records_of_what_the_host_runs(self):
        """Where the apply of its plugins then fails, the host still runs that apply's manifest: the records say so (what the receiver
        hands out included), and the error says to save its Plugins, never that the agent runs nothing."""
        box = self.under_way('lands', own_fails=True)
        error = str(box['error'])
        self.assertIn('its plugins were not applied again: stand-in', error)
        for words in ('runs nothing', NO_COPY, 'set it aside'):
            self.assertNotIn(words, error)
        text = self.manifest_files()[0]
        self.assertEqual(json.loads(text)['counter'], box['beside']['counter'])
        self.assertEqual(sfagent.get(self.conn, 'nas')['manifest_sha'], hashlib.sha256(text).hexdigest(), 'the records follow the host')
        self.assertEqual(self.conn.scalar("SELECT manifest FROM agent_deliveries WHERE host = 'nas'").encode(), text)
        self.assertIsNone(sfagent.get(self.conn, 'nas')['manifest_aside'])
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def test_an_apply_under_way_that_the_host_refuses_once_the_setup_looked_is_said_as_an_apply_beside_it(self):
        """That apply puts the delivery back, so this controller holds the very bytes the setup set aside, its own copy, which the setup
        had no signature for: said as an apply beside the setup, never as a copy that does not verify; its own apply replaces it."""
        box = self.under_way('refused')
        got, first = box['got'], hashlib.sha256(self.first).hexdigest()
        self.assertIsInstance(box['beside'], sfagent.AgentError)
        counter = json.loads(self.first)['counter']
        self.assertEqual(got['manifest'], {'outcome': 'set-aside', 'sha256': first, 'counter': counter})
        self.assertIn(f'nas ran this controller\'s own manifest (sha256 {first}, counter {counter}), but {BESIDE_CAUSE}, so the setup set it aside',
                      got['warning'])
        for cause in (NOT_ITS_OWN, NO_COPY):
            self.assertNotIn(cause, got['warning'])
        text = self.manifest_files()[0]
        self.assertEqual(json.loads(text)['counter'], counter + 2, 'above the counter the refused apply raised')
        self.assertIn(f'put manifest {counter + 2} in its place', got['warning'])
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'])

    def test_a_line_that_names_no_ml_dsa_key_of_this_vault_takes_nothing_back(self):
        """A line from a setup of before (no mldsa87=) would record Ed25519 alone over a pin already there: refused first."""
        self.install()
        key = self.monitoring()
        line = f'storageforge-agent-adopt {test_agent.MACHINE} ssh-ed25519 {key}'
        with self.assertRaisesRegex(sfagent.AgentError, 'names no mldsa87= of it'):
            agentmonitor.adopt_again(self.db, 'nas', line, 'test')
        self.assertEqual(pqsign.pinned(self.conn, 'agent', 'nas')['mode'], 'required', 'the pin stays')

    def test_an_answer_with_no_ml_dsa_key_at_all_is_said_never_a_plain_success(self):
        """A host restored from an old backup: the controller pinned the twin, and the program answering is one of before."""
        self.install()
        self.conn.execute("UPDATE agents SET mldsa_key = NULL WHERE host = 'nas'")
        self.old = True
        got = sfagent.apply(self.db, 'nas', [], actor='test')
        self.assertEqual(got['mldsa'], 'old-agentctl')
        self.assertIn('set the agent up again', got['warning'])
        self.assertIn('setup-again nas', got['warning'])
        row = sfagent.get(self.conn, 'nas')
        self.assertIsNone(row['mldsa_key'])
        self.assertEqual(row['detail'], got['warning'], 'on the agent\'s line')
        self.assertIn(('agent.mldsa', 'failed'), self.audit())


def v0611_build_differs(old: Path) -> str | None:
    """Why the v0.6.11 programs in old cannot be run here, or None. The release key is compiled into storageforge-agentctl and the agent,
    and each checkout's tests make their own (test_agent.TARGET): programs built with another checkout's key refuse this run's image
    and plugins as unsigned, which says nothing of the code. A byte search finds the key's base64 in a program built with it."""
    signers = test_agent.TARGET / 'release_signers'
    keys = re.findall(r'ssh-ed25519 ([A-Za-z0-9+/=]+)', signers.read_text())
    for name in ('storageforge-agentctl', 'storageforge-agent'):
        program = old / name
        if not program.is_file() or not keys or not all(k.encode() in program.read_bytes() for k in keys):
            return (f'{program} is not a v0.6.11 build with this checkout\'s test release key ({signers}), which is compiled in. Build one for '
                    f'this checkout, offline: git archive v0.6.11 storageforge-indexer | tar -x -C DIR; then in DIR/storageforge-indexer, '
                    f'STORAGEFORGE_RELEASE_SIGNERS={signers} CARGO_TARGET_DIR=DIR/target cargo build --offline --locked -p storageforge-agent '
                    '--bins; and set STORAGEFORGE_TEST_V0611_AGENT=DIR/target/debug')
    return None


@unittest.skipUnless(shutil.which('cargo') and os.environ.get('STORAGEFORGE_TEST_V0611_AGENT'),
                     'needs STORAGEFORGE_TEST_V0611_AGENT: the folder of v0.6.11\'s storageforge-agentctl and storageforge-agent, built from '
                     '`git archive v0.6.11` with STORAGEFORGE_RELEASE_SIGNERS=target/agent-test/release_signers')
class RealV0611(LostAnswer, test_agent.Base):
    """The real programs of v0.6.11 on the host, enrolled as that release enrolled them, then the controller of this tree."""

    def setUp(self):
        super().setUp()
        old = Path(os.environ['STORAGEFORGE_TEST_V0611_AGENT'])
        why = v0611_build_differs(old)
        if why:
            self.skipTest(why)
        self.new_program = self.program
        self.program = (old / 'storageforge-agentctl').read_bytes()
        shutil.copy(old / 'storageforge-agentctl', self.tmp / 'agentdir/x86_64/storageforge-agentctl')
        folder = self.tmp / 'v0611'
        folder.mkdir()
        (folder / 'storageforge-agent').symlink_to(old / 'storageforge-agent')
        with mock.patch.object(test_agent, 'build', return_value=folder):
            self.host.runtime('docker')          # the runtime starts v0.6.11's agent

    def enrolled_as_v0611(self) -> dict:
        """Enrolled as v0.6.11 enrolled it: its controller had no twin and no refusal of an old program, so controller_signers holds the
        Ed25519 line alone and the manifest in force is signed with Ed25519 alone. Then this tree's release is put in place: its
        storageforge-agentctl in STORAGEFORGE_AGENT_DIR, and its agent in the image (the stand-in docker starts it from then on)."""
        self.assertFalse(sfagent.knows_mldsa(self.program))
        docker_that_inspects(self, self.tmp / 'v0611/storageforge-agent')
        with as_v0611():
            self.install()
        self.conn.execute("DELETE FROM pq_verifiers WHERE kind = 'agent' AND host = 'nas'")
        before = sfagent.get(self.conn, 'nas')
        self.assertIsNone(before['mldsa_key'])
        self.assertEqual((self.host.root / 'etc/storageforge-agent/controller_signers').read_text(), sfagent.signers_line(self.keys()[0]) + '\n')
        self.assertIsNone(pqsign.split((self.manifest_dir / 'manifest.json.sig').read_text()).pq)
        shutil.copy(self.out / 'storageforge-agentctl', self.tmp / 'agentdir/x86_64/storageforge-agentctl')
        return before

    def new_image(self):
        """What an apply of this release pulls: the stand-in docker runs this tree's agent from then on. Until then a start or a restart
        makes the container again from the image in force, which is v0.6.11's."""
        docker_that_inspects(self, self.out / 'storageforge-agent')

    def assert_old_agent_keeps_its_key(self):
        """The old agent, still running in the container in force, checks its manifest again every 30 s and wipes its key on anything
        that can only be tampering. With the new signers beside a manifest signed again it finds problems (it reads no ML-DSA line),
        and nothing it takes for tampering."""
        var = self.host.root / 'var/lib/storageforge-agent'
        p = subprocess.run([str(self.tmp / 'v0611/storageforge-agent'), 'check', '--etc', str(self.host.root / 'etc/storageforge-agent'),
                            '--manifest', str(var / 'manifest'), '--state', str(var / 'state')], capture_output=True, text=True, timeout=30)
        report = json.loads(p.stdout)
        self.assertEqual(report['tamper'], [], report)
        self.assertFalse((var / 'state/wiped').exists())

    @property
    def manifest_dir(self) -> Path:
        return self.host.root / 'var/lib/storageforge-agent/manifest'

    def assert_kept(self, before: dict):
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual((row['public_key'], row['fingerprint']), (before['public_key'], before['fingerprint']))
        self.assertEqual(self.host.agentctl().read_bytes(), self.new_program)
        self.assertEqual(pqsign.pinned(self.conn, 'agent', 'nas')['mode'], 'required')
        self.assertIsNotNone(pqsign.split((self.manifest_dir / 'manifest.json.sig').read_text()).pq)

    def test_the_real_old_programs_are_refused_apply_and_set_up_again_in_place(self):
        before = self.enrolled_as_v0611()
        with self.assertRaises(sfagent.AgentError) as cm:
            sfagent.apply(self.db, 'nas', [], actor='test')
        self.assertEqual(cm.exception.code, 'setup-again')
        # what the old program answers an apply, had it been sent: no ML-DSA-87 key, said as such
        with mock.patch.object(sfagent, 'old_agentctl', return_value=False):
            got = sfagent.apply(self.db, 'nas', [], actor='test')
        self.assertEqual(got['mldsa'], 'old-agentctl', got)
        self.new_image()
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual((got['mldsa'], got['warning']), ('pinned-now', None), got)
        self.assert_kept(before)
        self.assertIsNotNone(sfagent.get(self.conn, 'nas')['mldsa_key'])

    def test_a_stopped_old_agent_set_up_again_starts_passes_the_check_and_takes_its_plugins(self):
        before = self.enrolled_as_v0611()
        manifest = (self.manifest_dir / 'manifest.json').read_bytes()
        sfagent.lifecycle(self.db, 'nas', 'stop', 'test')
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual(got['state'], 'stopped')
        self.assertIn('start it, then save its Plugins', got['warning'])
        self.assert_kept(before)
        self.assertEqual((self.manifest_dir / 'manifest.json').read_bytes(), manifest, 'the manifest in force, signed again')
        # what the warning says, step by step: the check finds nothing to wipe it for, it starts (v0.6.11's agent, from the image in force),
        # its line offers Plugins as it is running, and saving them pins the agent's key and moves it to the new image
        checked = agentguard.check(self.db, 'nas', 'test')
        self.assertTrue(checked['checked'] and checked['clean'], checked)
        self.assertEqual(sfagent.lifecycle(self.db, 'nas', 'start', 'test')['state'], 'running')
        self.assertEqual(sfagent.get(self.conn, 'nas')['state'], 'running')
        self.assert_old_agent_keeps_its_key()
        checked = agentguard.check(self.db, 'nas', 'test')
        self.assertTrue(checked['checked'] and checked['clean'], checked)
        self.new_image()
        self.assertEqual(sfagent.apply(self.db, 'nas', [], actor='test')['mldsa'], 'pinned-now')

    def test_an_old_agent_whose_apply_fails_after_the_setup_is_kept_by_the_next_check(self):
        before = self.enrolled_as_v0611()
        inner = sfagent.apply
        with mock.patch.object(sfagent, 'apply', side_effect=sfagent.AgentError('stand-in: the image signature did not verify', 'image')):
            with self.assertRaisesRegex(sfagent.AgentError, 'Save its Plugins to apply them'):
                sfagent.setup_again(self.db, 'nas', 'test')
        self.assert_kept(before)
        self.assert_old_agent_keeps_its_key()
        self.conn.execute("UPDATE agents SET checked_at = NULL WHERE host = 'nas'")
        self.assertEqual(agentguard.due(self.conn), ['nas'])
        self.assertEqual(agentguard.tick(self.db), 1)
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual(row['state'], 'running', row['detail'])
        self.assertTrue(json.loads(row['check_json'])['clean'], row['check_json'])
        self.assertEqual(sfagent.lifecycle(self.db, 'nas', 'restart', 'test')['state'], 'running')
        self.assert_old_agent_keeps_its_key()
        self.new_image()
        self.assertEqual(inner(self.db, 'nas', [], actor='test')['mldsa'], 'pinned-now')

    def test_a_lost_apply_answer_on_a_stopped_old_agent_starts_with_nothing_and_then_takes_its_plugins(self):
        """The old programs took manifest N+1 and its answer never came back: before this, Set up again put the twin's signers in front of
        it, start was refused and the check wiped the agent. Now it is set aside, and every step the line names works."""
        self.enrolled_as_v0611()
        lost = self.lost_answer()
        self.assertTrue(agentguard.check(self.db, 'nas', 'test')['clean'], 'it passed the check before Set up again')
        sfagent.lifecycle(self.db, 'nas', 'stop', 'test')
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual((got['state'], got['manifest']), ('stopped', {'outcome': 'set-aside', 'sha256': lost['sha'], 'counter': lost['counter']}))
        self.assertIn('save its Plugins, which puts a manifest in place and starts it', got['warning'])
        self.assertNotIn('start it', got['warning'])
        self.assert_set_aside(lost)
        self.assertEqual(self.host.agentctl().read_bytes(), self.new_program)
        self.assertEqual(pqsign.pinned(self.conn, 'agent', 'nas')['mode'], 'required')
        self.assert_old_agent_keeps_its_key()
        checked = agentguard.check(self.db, 'nas', 'test')
        self.assertTrue(checked['checked'] and checked['clean'], checked)
        started = sfagent.lifecycle(self.db, 'nas', 'start', 'test')
        self.assertEqual(started['state'], 'running')
        self.assertIn('runs nothing until its Plugins are saved', started['warning'])
        self.assert_old_agent_keeps_its_key()
        checked = agentguard.check(self.db, 'nas', 'test')
        self.assertTrue(checked['checked'] and checked['clean'], checked)
        self.assertEqual(sfagent.lifecycle(self.db, 'nas', 'status', 'test')['counter'], lost['counter'], 'the record of the manifest set aside stays')
        self.new_image()
        got = sfagent.apply(self.db, 'nas', [self.plugin('probe')], actor='test')
        self.assertEqual(got['mldsa'], 'pinned-now')
        self.assertGreater(got['counter'], lost['counter'], 'signed above the counter the host holds, so it was taken')
        self.assertIsNotNone(pqsign.split((self.manifest_dir / 'manifest.json.sig').read_text()).pq)

    def test_a_lost_apply_answer_on_an_old_agent_whose_apply_fails_after_the_setup_is_kept_and_takes_its_plugins_later(self):
        self.enrolled_as_v0611()
        lost = self.lost_answer()
        inner = sfagent.apply
        with mock.patch.object(sfagent, 'apply', side_effect=sfagent.AgentError('stand-in: the image signature did not verify', 'image')):
            with self.assertRaisesRegex(sfagent.AgentError, 'set it aside.*runs nothing until its Plugins are saved.*Save its Plugins to put a manifest in place'):
                sfagent.setup_again(self.db, 'nas', 'test')
        self.assert_set_aside(lost)
        self.assert_old_agent_keeps_its_key()
        self.conn.execute("UPDATE agents SET checked_at = NULL WHERE host = 'nas'")
        self.assertEqual(agentguard.due(self.conn), ['nas'])
        self.assertEqual(agentguard.tick(self.db), 1)
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual(row['state'], 'running', row['detail'])
        self.assertTrue(json.loads(row['check_json'])['clean'], row['check_json'])
        self.new_image()
        got = inner(self.db, 'nas', [self.plugin('probe')], actor='test')
        self.assertEqual(got['mldsa'], 'pinned-now')
        self.assertGreater(got['counter'], lost['counter'])

    def test_installing_with_the_old_program_is_refused_before_anything_is_enrolled(self):
        sfagent.switch(self.conn, 'nas', True, 'test')
        with self.assertRaisesRegex(sfagent.AgentError, 'predates ML-DSA-87 signatures.*nothing was enrolled.*agent/build.sh'):
            sfagent.install_precheck(self.conn, 'nas', False)
        with self.assertRaisesRegex(sfagent.AgentError, 'predates ML-DSA-87'):
            sfagent.install(self.db, 'nas', 'test')
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual((row['state'], row['fingerprint']), ('on', None), 'nothing enrolled, and Install still the action')
        self.assertEqual(self.setups, [], 'nothing reached the host')


class RefusedBeforeEnrolling(trust.Base):
    """A storageforge-agentctl from before ML-DSA-87, or a setup line that names no twin of this vault, is refused before anything is
    pinned or enrolled: an agent enrolled behind Ed25519 alone would be refused every apply, and Set up again takes no agent that failed."""

    def setUp(self):
        super().setUp()
        vault.Vault(self.db, self.conn, trust.SECRET).init()
        deploy.set_access(self.conn, 'nas', 'ready', '', 'test')
        sfagent.switch(self.conn, 'nas', True, 'test')
        self.ran = []
        for target, f, value in ((sfagent, 'agent_image', 'x'), (sfagent, 'image_signature', 'x'), (sfagent, 'agentctl_program', b'\x7fELF of v0.6.11'),
                                 (deploy, 'run', lambda *a, **kw: self.ran.append(kw.get('ref')) or {'status': 'ok', 'output': ''})):
            p = mock.patch.object(target, f, return_value=value) if f != 'run' else mock.patch.object(target, f, value)
            p.start()
            self.addCleanup(p.stop)

    def test_install_with_a_program_of_before(self):
        with self.assertRaisesRegex(sfagent.AgentError, 'predates ML-DSA-87 signatures.*nothing was enrolled: put the one of this release there'):
            sfagent.install_precheck(self.conn, 'nas', False)
        with self.assertRaisesRegex(sfagent.AgentError, 'predates ML-DSA-87'):
            sfagent.install(self.db, 'nas', 'test')
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual((row['state'], row['fingerprint']), ('on', None), 'nothing enrolled: Install is still the action')
        self.assertEqual(self.ran, [], 'nothing reached the host')

    def monitoring(self):
        self.conn.execute("UPDATE agents SET mode = 'monitoring' WHERE host = 'nas'")

    def test_the_setup_of_a_monitoring_host_with_a_program_of_before(self):
        self.monitoring()
        with self.assertRaisesRegex(sfagent.AgentError, 'predates ML-DSA-87.*agent/build.sh'):
            agentmonitor.setup(self.db, 'nas')

    def test_an_adopt_line_that_names_no_twin_of_this_vault(self):
        self.monitoring()
        with vault.Vault(self.db, self.conn, trust.SECRET).unlock() as v:
            twin = sfagent.ensure_pq_key(v)
        key = base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + b'k' * 32).decode()
        line = f'storageforge-agent-adopt {trust.MACHINE.replace("0", "1")} ssh-ed25519 {key}'
        for bad in (line, line + ' mldsa87=' + 'ab' * 32):
            with self.assertRaisesRegex(agentmonitor.MonitoringError, 'names no mldsa87= of .* this vault.*Nothing was pinned or enrolled'):
                agentmonitor.adopt(self.db, 'nas', bad, 'test')
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual((row['state'], row['fingerprint'], row['host_key']), ('on', None, None))
        self.assertNotEqual(self.conn.scalar("SELECT machine_id FROM hosts WHERE hostname = 'nas'"), trust.MACHINE.replace('0', '1'))
        self.assertFalse((Path(os.environ['STORAGEFORGE_DATA_DIR']) / 'known_hosts').exists(), 'no host key pinned')
        self.assertIsNone(pqsign.pinned(self.conn, 'agent', 'nas'))
        # the line of this release's setup gets past that check (and on to the host key)
        with mock.patch.object(agentmonitor, '_pin', side_effect=agentmonitor.MonitoringError('reached the pin')):
            with self.assertRaisesRegex(agentmonitor.MonitoringError, 'reached the pin'):
                agentmonitor.adopt(self.db, 'nas', line + ' mldsa87=' + pqsign.sha256_hex(twin), 'test')

    def test_set_up_again_on_a_monitoring_host_with_no_agent_names_adopting(self):
        self.monitoring()
        with self.assertRaisesRegex(sfagent.AgentError, 'no agent enrolled: run its setup by hand and adopt the host from the line it prints') as cm:
            sfagent.setup_again_precheck(self.conn, 'nas')
        self.assertNotIn('Install', str(cm.exception), 'a monitoring-only host has no Install')


class InForceCopy(trust.Base):
    """What the controller signs again for Set up again: its own copy in agent_deliveries, by the copy's own digest, only when the stored
    signature is this controller's own over those bytes and the manifest names the agent and machine on record (sfagent.in_force_copy)."""

    def setUp(self):
        super().setUp()
        vault.Vault(self.db, self.conn, trust.SECRET).init()
        self.fp = self.enroll()
        with vault.Vault(self.db, self.conn, trust.SECRET).unlock() as v:
            sfagent.ensure_keys(v)
            self.twin = sfagent.ensure_pq_key(v)

    def held(self, agent=None, machine=None, counter=4, pq=False, signer=None, sign_text=None, namespace=None):
        with vault.Vault(self.db, self.conn, trust.SECRET).unlock() as v:
            pqs = (pqsign.twin_signer(v, sfagent.SIGNING_KEY), pqsign.public_raw(self.twin)) if pq else (None, None)
            text, sig = sfagent.manifest(signer or sfagent._signer(v), agent or self.fp, machine or trust.MACHINE, counter, test_agent.IMAGE, [],
                                         pq=pqs[0], pq_public=pqs[1])
            if sign_text is not None or namespace:
                sig = sfagent._sign(signer or sfagent._signer(v), (text if sign_text is None else sign_text).encode(), namespace or sfagent.NS_MANIFEST, *pqs)
        self.conn.execute('DELETE FROM agent_deliveries')
        sfagent.save_delivery(self.conn, 'nas', self.fp, counter, text, sig, [], tunnel=False)
        return text

    def copy(self):
        with vault.Vault(self.db, self.conn, trust.SECRET).unlock() as v:
            return sfagent.in_force_copy(v, self.conn, 'nas')

    def test_its_own_copy_ed25519_alone_or_both_by_its_own_digest(self):
        for pq in (False, True):
            text = self.held(pq=pq)
            self.assertEqual(self.copy(), {'sha': hashlib.sha256(text.encode()).hexdigest(), 'counter': 4, 'text': text})
        self.assertEqual(self.conn.scalar("SELECT manifest_sha FROM agents WHERE host = 'nas'"), 'm' * 64, 'whatever manifest_sha says')

    def test_anything_else_is_no_copy(self):
        from cryptography.hazmat.primitives.asymmetric import ed25519
        cases = {'another agent': dict(agent='SHA256:other'), 'another machine': dict(machine='f' * 32),
                 'a signature over other bytes': dict(sign_text='{"other":1}'), 'another key': dict(signer=ed25519.Ed25519PrivateKey.generate()),
                 'its own key in the request namespace': dict(namespace=sfagent.NS_REQUEST),
                 'both its keys in the request namespace': dict(namespace=sfagent.NS_REQUEST, pq=True)}
        for why, kw in cases.items():
            self.held(**kw)
            self.assertIsNone(self.copy(), why)
        # an ML-DSA block that is not by this vault's twin
        text = self.held(pq=True)
        self.assertIsNotNone(self.copy())
        sig = self.conn.scalar("SELECT signature FROM agent_deliveries WHERE host = 'nas'")
        other = mldsa.MLDSA87PrivateKey.generate()
        parts = pqsign.split(sig)
        forged = parts.ssh + '\n' + pqsign.encode_block(sfagent.NS_MANIFEST, raw(other), other.sign(pqsign.message(sfagent.NS_MANIFEST, text.encode())))
        self.conn.execute("UPDATE agent_deliveries SET signature = :s WHERE host = 'nas'", {'s': forged})
        self.assertIsNone(self.copy(), 'an ML-DSA block by another key')
        for spoiled in ('', 'not a signature'):
            self.conn.execute("UPDATE agent_deliveries SET signature = :s WHERE host = 'nas'", {'s': spoiled})
            self.assertIsNone(self.copy())
        self.conn.execute("UPDATE agent_deliveries SET manifest = 'not json', signature = 'x' WHERE host = 'nas'")
        self.assertIsNone(self.copy())
        self.conn.execute('DELETE FROM agent_deliveries')
        self.assertIsNone(self.copy(), 'no copy at all is no error either')


class SetupScript(unittest.TestCase):
    """The setup with a manifest in force to sign again: bash and shellcheck take it, whatever the signature holds."""

    def test_it_passes_bash_and_shellcheck(self):
        ed = 'ssh-ed25519 ' + base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + b'k' * 32).decode()
        pq = pqsign.public_line(bytes(range(256)) * 10 + bytes(32))
        text = sfagent.setup_script(ed, ed, b'\x7fELF STORAGEFORGE-MLDSA87-V1', mldsa_pub=pq, in_force=('a' * 64, "-----BEGIN $(touch x) 'y\n"))
        self.assertIn('msha=' + 'a' * 64, text)
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, capture_output=True, text=True).returncode, 0)
        shellcheck = shutil.which('shellcheck') or shutil.which('shellcheck', path=str(Path(sys.executable).parent))
        if shellcheck:
            # SC2064 (the trap) and SC1007/SC2086 are the setup's from before; nothing new may warn
            r = subprocess.run([shellcheck, '--severity=warning', '-e', 'SC1007,SC2086,SC2064', '-s', 'bash', '-'], input=text, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout[:3000])


class Texts(trust.Base):
    """Every piece of advice names the action that works, and tells an old storageforge-agentctl from a key not reported yet."""

    def setUp(self):
        super().setUp()
        vault.Vault(self.db, self.conn, trust.SECRET).init()

    def test_what_set_up_again_set_aside_is_read_strictly_and_goes_with_the_agent(self):
        """agents.manifest_aside read back: its plugins are the ones on record while no delivery names any, a value of another shape is
        still a manifest set aside (never nothing set aside), and it goes when the agent is removed."""
        self.enroll()
        aside = {'outcome': 'set-aside', 'sha256': 'a' * 64, 'counter': 7, 'plugins': ['probe', 'disks']}
        self.conn.execute("UPDATE agents SET manifest_sha = NULL, manifest_aside = :a WHERE host = 'nas'", {'a': json.dumps(aside)})
        self.assertEqual(sfagent.plugins_of(self.conn, 'nas'), ['probe', 'disks'])
        self.assertEqual({a['host']: a for a in sfagent.view(self.conn)}['nas']['manifest_aside'], aside)
        self.assertEqual(agentwatch.plugins_by_host(self.conn), {}, 'what the agent runs is the delivery alone')
        # a delivery (an apply in flight leaves one before it is recorded) is what the agent is to run: it comes first
        self.conn.execute("INSERT INTO agent_deliveries (host, fingerprint, counter, manifest, signature, plugins_json, updated_at) "
                          "VALUES ('nas', 'SHA256:nas', 8, :m, 'sig', '[]', 1)", {'m': json.dumps({'plugins': [{'name': 'heartbeat'}]})})
        self.assertEqual(sfagent.plugins_of(self.conn, 'nas'), ['heartbeat'])
        self.assertIsNone(sfagent.aside_of(None))
        self.assertEqual(sfagent.aside_of('not json'), {'outcome': 'set-aside', 'sha256': None, 'counter': None, 'plugins': []})
        self.assertEqual(sfagent.aside_of(json.dumps({'outcome': 'none', 'sha256': 'X' * 64, 'counter': True, 'plugins': ['a', 3, '', {'b': 1}]})),
                         {'outcome': 'none', 'sha256': None, 'counter': None, 'plugins': ['a']})
        self.assertEqual(sfagent.aside_of(json.dumps(['probe']))['plugins'], [], 'not the object it is: no plugins known')
        with mock.patch.object(sfagent, 'call', side_effect=sfagent.AgentError('stand-in: the host is not reached')):
            sfagent.remove(self.db, 'nas', 'test')
        self.assertIsNone(sfagent.get(self.conn, 'nas')['manifest_aside'])
        self.assertEqual(sfagent.plugins_of(self.conn, 'nas'), [])

    def test_a_manifest_set_aside_is_said_with_the_cause_that_can_leave_it(self):
        """The line and the answer name what was set aside and what can really have left it there: a manifest this controller holds no
        copy of is what an apply whose answer never came back leaves, under this release as under v0.6.11 (both put the delivery back);
        the very bytes held here, whose copy does not verify as this controller's own, are what a changed database row or another
        agent's or machine's copy leaves, never a lost answer, which leaves another manifest on the host."""
        sha, held = 'a' * 64, 'b' * 64
        then = f'so the setup set it aside ({sfagent.SET_ASIDE} on the host) rather than leave it behind signers that refuse it'
        for held_sha in (held, None):
            self.assertEqual(sfagent._aside('nas', {'outcome': 'set-aside', 'sha256': sha, 'counter': 4}, held_sha),
                             f'nas ran a manifest {NO_COPY} (sha256 {sha}, counter 4; {NO_COPY_CAUSE}), {then}')
        self.assertEqual(sfagent._aside('nas', {'outcome': 'set-aside', 'sha256': sha, 'counter': None}, held),
                         f'nas ran a manifest {NO_COPY} (sha256 {sha}, counter not named; {NO_COPY_CAUSE}), {then}')
        self.assertEqual(sfagent._aside('nas', {'outcome': 'set-aside', 'sha256': sha, 'counter': 4}, sha),
                         f'nas ran a manifest {NOT_ITS_OWN} (sha256 {sha}, counter 4; {NOT_ITS_OWN_CAUSE}), {then}')
        # its own copy, from a setup written before the apply that put it there: that is the cause, and nothing else is said
        stale = sfagent._aside('nas', {'outcome': 'set-aside', 'sha256': sha, 'counter': 4}, sha, stale='by-hand')
        self.assertEqual(stale, f'nas ran this controller\'s own manifest (sha256 {sha}, counter 4), but the setup run there by hand was written '
                                f'before it was applied (it carried no signature for it), {then}')
        # its own copy, which an apply beside a setup made through deploy access changed after the setup was made from it
        beside = sfagent._aside('nas', {'outcome': 'set-aside', 'sha256': sha, 'counter': 4}, sha, stale='beside')
        self.assertEqual(beside, f'nas ran this controller\'s own manifest (sha256 {sha}, counter 4), but {BESIDE_CAUSE}, {then}')
        # an earlier manifest than the copy of its own held here: what an apply of that copy leaves before it lands, never a lost answer
        behind = sfagent._aside('nas', {'outcome': 'set-aside', 'sha256': sha, 'counter': 4}, held, behind=5)
        self.assertEqual(behind, f'nas ran a manifest {BEHIND} (sha256 {sha}, counter 4; {BEHIND_CAUSE.format(counter=5)}), {then}')
        for said in (stale, beside, behind, sfagent._aside('nas', {'outcome': 'none', 'sha256': None, 'counter': None}, held)):
            self.assertNotIn('never came back', said)
            self.assertNotIn('does not verify', said)
        self.assertNotIn('earlier release', sfagent._aside('nas', {'outcome': 'set-aside', 'sha256': sha, 'counter': 4}, held))

    def test_the_line_the_notification_and_the_inventory_tell_the_two_cases_apart(self):
        self.enroll()
        b = agentwatch.batch_signatures(self.conn)['nas']
        self.assertEqual((b['state'], b['old_agentctl']), ('unpinned', True))
        self.assertIn('set the agent up again', b['note'])
        self.assertIn('storageforge-index agent setup-again nas', b['note'])
        self.assertIn('set the agent up again', agentwatch.problems(self.conn)['agent-batch-pq:nas'][3])
        inv = inventory(self.conn)
        self.assertIn('setup-again nas', inv['agent-batch-signatures:nas']['action'])
        self.assertIn('Set up again', inv['verifier:agent:nas']['action'])
        self.assertNotIn('Install', inv['agent-batch-signatures:nas']['action'] + inv['verifier:agent:nas']['action'], 'Install refuses an enrolled agent')
        self.assertTrue(sfagent.view(self.conn)[0]['setup_again'])
        # one whose storageforge-agentctl pinned the controller's twin, whose agent has not reported its key yet
        pqsign.record(self.conn, 'agent', 'nas', mode='required', public='ab' * 32, actor='test')
        b = agentwatch.batch_signatures(self.conn)['nas']
        self.assertFalse(b['old_agentctl'])
        self.assertIn('save its Plugins: the apply pins the key', b['note'])
        self.assertNotIn('set the agent up again', b['note'])
        inv = inventory(self.conn)
        self.assertIn('Save its Plugins', inv['agent-batch-signatures:nas']['action'])
        self.assertEqual(inv['verifier:agent:nas']['status'], 'hybrid')
        self.assertFalse(sfagent.view(self.conn)[0]['setup_again'])

    def test_an_agent_on_the_old_tunnel_is_told_what_installs_the_image(self):
        fpr = self.enroll()
        self.peer(fpr, claims={'version': '0.5.7', 'claims': {}})
        inv = inventory(self.conn)
        self.assertIn('Set up again', inv['agent-tunnel:nas']['action'])
        self.assertNotIn('Enroll again', inv['agent-tunnel:nas']['action'])
        pqsign.record(self.conn, 'agent', 'nas', mode='required', public='ab' * 32, actor='test')
        self.assertIn('Save its Plugins', inventory(self.conn)['agent-tunnel:nas']['action'])
        self.assertIn('Set up again on its line applies it', agentwatch.MEANWHILE['monitoring'])

    def test_the_receivers_refusal_names_both_actions(self):
        from cryptography.hazmat.primitives.asymmetric import ed25519
        key = ed25519.Ed25519PrivateKey.generate()
        body = b'{"batch":1}'
        with self.assertRaises(agenttunnel.BatchRefused) as cm:
            agenttunnel.check_batch(raw(key), None, body, agenttunnel.sign_batch(key, body))
        self.assertEqual(cm.exception.kind, 'pq-unpinned')
        self.assertIn('Set up again', cm.exception.why)
        self.assertIn('saving its Plugins', cm.exception.why)

    def test_the_setup_again_advice_of_the_verifier_rows(self):
        self.assertIn('storageforge-index agent setup-again HOST', pqsign.SETUP_AGAIN['agent'])
        self.assertIn('Set up again', pqsign.OPENSSL_OLD['agent'])
        self.assertEqual(pqsign.SETUP_AGAIN['deploy'], 'set up deploy access again to get post-quantum signatures', 'not this package\'s')

    def test_learn_mldsa_tells_an_old_program_from_a_key_not_made_yet(self):
        self.enroll()
        row = sfagent.get(self.conn, 'nas')
        got = sfagent.learn_mldsa(self.db, self.conn, 'nas', 'test', row, dict(V0611_APPLY))
        self.assertEqual(got['mldsa'], 'old-agentctl')
        self.assertIn('set the agent up again', got['warning'])
        self.assertEqual(sfagent.get(self.conn, 'nas')['detail'], got['warning'])
        actions = [tuple(r) for r in self.conn.all("SELECT action, outcome FROM audit_log WHERE action = 'agent.mldsa'")]
        self.assertEqual(actions, [('agent.mldsa', 'failed')])
        got = sfagent.learn_mldsa(self.db, self.conn, 'nas', 'test', row, dict(V0611_APPLY, mldsa_public=None))
        self.assertEqual(got['mldsa'], 'none')
        self.assertIn('save its Plugins again', got['warning'])
        self.assertIsNone(sfagent.get(self.conn, 'nas')['mldsa_key'])


class Routes(trust.Routes):
    """POST /api/agents/<host>/setup-again and the accept bound to the key shown."""

    def setUp(self):
        super().setUp()
        deploy.set_access(self.conn, 'nas', 'ready', '', 'test')
        for f, value in (('agent_image', 'x'), ('image_signature', 'x'), ('agentctl_program', b'\x7fELF STORAGEFORGE-MLDSA87-V1')):
            p = mock.patch.object(sfagent, f, return_value=value)
            p.start()
            self.addCleanup(p.stop)
        self.started = []
        p = mock.patch.object(sfagent, 'start_setup_again', lambda db, host, actor: self.started.append(host) or ('g' * 32, sfagent.SETTING_UP))
        p.start()
        self.addCleanup(p.stop)

    def test_the_rule_and_the_password(self):
        self.assertEqual(permissions.required('POST', '/api/agents/nas/setup-again'), 'keys.manage')
        self.assertEqual(permissions.required('POST', '/api/agents/nas/mldsa/accept'), 'keys.manage')
        self.assertEqual(self.client('viewer').post('/api/agents/nas/setup-again', json={}).status_code, 403)
        keeper = self.client('keeper')
        with keeper.session_transaction() as s:
            s['auth_at'] = 0
        self.assertTrue(keeper.post('/api/agents/nas/setup-again', json={}).get_json().get('reauth'))
        self.assertEqual(self.started, [])
        got = self.client('keeper').post('/api/agents/nas/setup-again', json={})
        self.assertEqual(got.status_code, 202, got.get_json())
        self.assertEqual((got.get_json()['group_id'], got.get_json()['detail']), ('g' * 32, sfagent.SETTING_UP))
        self.assertEqual(self.started, ['nas'])

    def test_a_privileged_plugin_applied_again_takes_an_admin(self):
        with mock.patch.object(sfagent, 'plugins_of', return_value=['heartbeat', 'disks']):
            got = self.client('keeper').post('/api/agents/nas/setup-again', json={})
            self.assertEqual((got.status_code, got.get_json()['code']), (403, 'privilege'))
            self.assertIn('disks declares privileges', got.get_json()['error'])
            self.assertEqual(self.client('root').post('/api/agents/nas/setup-again', json={}).status_code, 202)
        self.assertEqual(self.started, ['nas'])

    def test_what_is_not_enrolled_and_a_monitoring_host_without_its_line(self):
        self.conn.execute("UPDATE agents SET state = 'removed', fingerprint = NULL WHERE host = 'nas'")
        got = self.client('root').post('/api/agents/nas/setup-again', json={})
        self.assertEqual(got.status_code, 409)
        self.assertIn('Install sets one up', got.get_json()['error'])
        self.conn.execute("UPDATE agents SET mode = 'monitoring' WHERE host = 'nas'")
        got = self.client('root').post('/api/agents/nas/setup-again', json={})
        self.assertEqual(got.status_code, 409)
        self.assertIn('adopt the host from the line it prints', got.get_json()['error'])
        self.conn.execute("UPDATE agents SET state = 'running', fingerprint = 'SHA256:nas', mode = 'monitoring' WHERE host = 'nas'")
        got = self.client('root').post('/api/agents/nas/setup-again', json={})
        self.assertEqual((got.status_code, got.get_json()['code']), (400, 'line'))
        with mock.patch.object(agentmonitor, 'adopt_again', return_value={'host': 'nas', 'state': 'running', 'mldsa_key': 'SHA256:pq'}) as adopt:
            got = self.client('keeper').post('/api/agents/nas/setup-again', json={'line': 'storageforge-agent-adopt x'})
        self.assertEqual(got.status_code, 200, got.get_json())
        self.assertEqual(adopt.call_args.args[1:3], ('nas', 'storageforge-agent-adopt x'))
        self.assertEqual(self.started, [])

    def test_the_setup_download_of_an_enrolled_host_signs_again_and_says_so_in_the_audit_log(self):
        """GET setup of an enrolled monitoring-only host carries the manifest it runs signed again: a signature on every download."""
        self.conn.execute("UPDATE agents SET mode = 'monitoring' WHERE host = 'nas'")
        with vault.Vault(self.db, self.conn, trust.SECRET).unlock() as v:
            sfagent.ensure_keys(v)
            sfagent.ensure_pq_key(v)
        with mock.patch.object(sfagent, 'resigned_in_force', return_value={'sha': 'a' * 64, 'counter': 7, 'signature': 'SIGNED AGAIN'}):
            got = self.client('keeper').get('/api/agents/nas/setup')
        self.assertEqual(got.status_code, 200, got.get_json())
        self.assertIn('SIGNED AGAIN', got.get_json()['script'])
        rows = self.conn.all("SELECT actor, outcome, target_host, detail_json FROM audit_log WHERE action = 'agent.manifest-resign'")
        self.assertEqual([(a, o, t, json.loads(d)) for a, o, t, d in rows], [('web:keeper', 'ok', 'nas', {'how': 'setup-download', 'sha256': 'a' * 64, 'counter': 7})])
        with mock.patch.object(sfagent, 'resigned_in_force', return_value=None):
            self.assertEqual(self.client('keeper').get('/api/agents/nas/setup').status_code, 200)
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'agent.manifest-resign'"), 1, 'nothing signed, nothing to say')
        self.assertEqual(self.client('viewer').get('/api/agents/nas/setup').status_code, 403)

    def test_the_plugins_answer_keeps_the_apply_warning_beside_the_files_note(self):
        with mock.patch.object(sfagent, 'apply', return_value={'host': 'nas', 'state': 'running', 'mldsa': 'old-agentctl', 'warning': 'set the agent up again'}):
            release = self.tmp / 'release' / 'x86_64'
            (release / 'files.plugin.json').write_text(json.dumps({'format': 1, 'name': 'files', 'needs': {'capabilities': ['SYS_ADMIN']}}))
            (release / 'files.plugin.sig').write_text('-----BEGIN SSH SIGNATURE-----\nAA==\n-----END SSH SIGNATURE-----\n')
            got = self.client('root').post('/api/agents/nas/plugins', json={'plugins': ['files']}).get_json()
        self.assertIn('set the agent up again', got['warning'])
        self.assertIn('ROOT ON THIS HOST', got['warning'])

    def keys(self):
        k0, k1, k2 = (mldsa.MLDSA87PrivateKey.generate() for _ in range(3))
        self.conn.execute("UPDATE agents SET mldsa_key = :k, mldsa_pending = :p WHERE host = 'nas'", {'k': b64(k0), 'p': b64(k1)})
        return k0, k1, k2

    def test_accept_takes_only_the_key_the_admin_was_shown(self):
        k0, k1, k2 = self.keys()
        shown = sfagent.view(self.conn)[0]['mldsa_pending']
        self.assertEqual(shown, fp(k1))
        self.conn.execute("UPDATE agents SET mldsa_pending = :p WHERE host = 'nas'", {'p': b64(k2)})     # an apply in the meantime
        root = self.client('root')
        got = root.post('/api/agents/nas/mldsa/accept', json={})
        self.assertEqual((got.status_code, got.get_json()['code']), (400, 'expect'))
        got = root.post('/api/agents/nas/mldsa/accept', json={'expect': shown})
        self.assertEqual((got.status_code, got.get_json()['code']), (409, 'pending-changed'))
        self.assertIn(fp(k2), got.get_json()['error'])
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual((row['mldsa_key'], row['mldsa_pending']), (b64(k0), b64(k2)), 'the key never shown is not pinned')
        detail = json.loads(self.conn.scalar("SELECT detail_json FROM audit_log WHERE action = 'agent.mldsa-accept' AND outcome = 'denied'"))
        self.assertEqual((detail['expected'], detail['after'], detail['before']), (fp(k1), fp(k2), fp(k0)))
        got = root.post('/api/agents/nas/mldsa/accept', json={'expect': fp(k2)})
        self.assertEqual(got.status_code, 200, got.get_json())
        self.assertEqual(sfagent.get(self.conn, 'nas')['mldsa_key'], b64(k2))
        detail = json.loads(self.conn.scalar("SELECT detail_json FROM audit_log WHERE action = 'agent.mldsa-accept' AND outcome = 'ok'"))
        self.assertEqual((detail['expected'], detail['after'], detail['before']), (fp(k2), fp(k2), fp(k0)))

    def test_an_apply_between_the_read_and_the_write_loses_nothing(self):
        """The comparison and the write are one guarded UPDATE: a key put in pending after the read is not the one written."""
        k0, k1, k2 = self.keys()
        real_get = sfagent.get

        def get(conn, name):
            row = real_get(conn, name)
            conn.execute("UPDATE agents SET mldsa_pending = :p WHERE host = :h", {'p': b64(k2), 'h': name})
            return row
        with mock.patch.object(sfagent, 'get', get), self.assertRaises(sfagent.AgentError) as cm:
            sfagent.accept_mldsa(self.db, 'nas', 'root', expect=fp(k1))
        self.assertEqual(cm.exception.code, 'pending-changed')
        row = real_get(self.conn, 'nas')
        self.assertEqual((row['mldsa_key'], row['mldsa_pending']), (b64(k0), b64(k2)))


class Page(unittest.TestCase):
    """Keys → Agents: Set up again on an enrolled agent's line, prominent where it is the action, and what it sends and says."""

    def classes(self, host='nas'):
        return "return T.hostButtons('%s').map((b) => [b.textContent, b.className]);" % host

    def test_set_up_again_is_prominent_where_it_is_the_action_and_follows_the_job(self):
        old = test_wave_agent.agent('nas', 'running', setup_again=True)
        done = old | {'setup_again': False, 'mldsa_key': 'SHA256:pq', 'detail': ''}
        fine = test_wave_agent.agent('web', 'running', setup_again=False, mldsa_key='SHA256:web')
        routes = {'GET /api/agents': [test_wave_agent.listing(old, fine), test_wave_agent.listing(old | {'detail': sfagent.SETTING_UP}, fine),
                                      test_wave_agent.listing(old | {'detail': sfagent.SETTING_UP}, fine), test_wave_agent.listing(done, fine)],
                  'POST /api/agents/nas/setup-again': {'status': 202, 'body': {'host': 'nas', 'group_id': 'g' * 32, 'detail': sfagent.SETTING_UP}}}
        got = test_wave_agent.run_page(self, 'await loadAgents(); ' + self.classes() + '', routes)['result']
        self.assertEqual(got[0], ['Set up again', 'btn pri sm'])
        got = test_wave_agent.run_page(self, 'await loadAgents(); ' + self.classes('web'), routes)['result']
        self.assertEqual(got[0], ['Set up again', 'btn ghost sm'], 'there when nothing needs it, not prominent')
        script = ("await loadAgents(); await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Set up again'));"
                  "for (let i = 0; i < 50 && !T.out.notes.some((n) => n.msg.includes('both ways')); i++) await T.settle();")
        got = test_wave_agent.run_page(self, script, routes)
        self.assertEqual(got['confirms'], ['Set the agent on nas up again?'])
        posts = [r for r in got['requests'] if r['method'] == 'POST']
        self.assertEqual([(r['path'], r['body']) for r in posts], [('/api/agents/nas/setup-again', {})])
        self.assertIn('post-quantum signatures both ways', got['notes'][-1]['msg'])
        self.assertEqual(got['notes'][-1]['kind'], 'info')

    def test_what_went_wrong_is_said_as_an_error(self):
        old = test_wave_agent.agent('nas', 'running', setup_again=True)
        routes = {'GET /api/agents': [test_wave_agent.listing(old), test_wave_agent.listing(old | {'detail': 'set up again: refused: another controller'})],
                  'POST /api/agents/nas/setup-again': {'status': 202, 'body': {'host': 'nas', 'group_id': 'g' * 32, 'detail': sfagent.SETTING_UP}}}
        script = ("await loadAgents(); await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Set up again'));"
                  "for (let i = 0; i < 50 && T.out.notes.length < 2; i++) await T.settle();")
        got = test_wave_agent.run_page(self, script, routes)
        self.assertEqual(got['notes'][-1]['kind'], 'error')
        self.assertIn('another controller', got['notes'][-1]['msg'])

    def test_what_is_to_be_done_still_is_said_as_an_error(self):
        """A stopped agent, a plugin left out: the job's end keeps it on the line (finish_setup_again), and it is no plain success."""
        for said, words in (('the agent is stopped, so its plugins were not applied again: start it, then save its Plugins', 'start it, then save its Plugins'),
                            ('the release has no plugin disks any more: it was left out', 'no plugin disks any more')):
            old = test_wave_agent.agent('nas', 'running', setup_again=True)
            done = old | {'setup_again': False, 'mldsa_key': 'SHA256:pq', 'detail': 'set up again: ' + said}
            routes = {'GET /api/agents': [test_wave_agent.listing(old), test_wave_agent.listing(old | {'detail': sfagent.SETTING_UP}), test_wave_agent.listing(done)],
                      'POST /api/agents/nas/setup-again': {'status': 202, 'body': {'host': 'nas', 'group_id': 'g' * 32, 'detail': sfagent.SETTING_UP}}}
            script = ("await loadAgents(); await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Set up again'));"
                      "for (let i = 0; i < 50 && T.out.notes.length < 2; i++) await T.settle();")
            got = test_wave_agent.run_page(self, script, routes)
            self.assertEqual(got['notes'][-1]['kind'], 'error', got['notes'])
            self.assertIn(words, got['notes'][-1]['msg'])
            self.assertNotIn('both ways', got['notes'][-1]['msg'])
            self.assertNotIn('set up again. set up again', got['notes'][-1]['msg'])

    def test_a_monitoring_only_host_is_set_up_again_by_hand_from_its_line(self):
        mon = test_wave_agent.agent('mon', 'running', mode='monitoring', setup_again=True)
        routes = {'GET /api/agents': test_wave_agent.listing(mon),
                  'POST /api/agents/mon/setup-again': {'body': {'host': 'mon', 'state': 'running', 'mldsa_key': 'SHA256:pq', 'warning': None}}}
        script = ("await loadAgents(); const d = T.box.all((e) => e.tagName === 'DETAILS' && e.children[0].textContent === 'Set up again')[0];"
                  "const form = d.all((e) => e.tagName === 'FORM')[0]; form.all((e) => e.tagName === 'TEXTAREA')[0].value = ' storageforge-agent-adopt l ';"
                  "await T.submit(form); return [d.open, T.hostButtons('mon').map((b) => b.textContent)];")
        got = test_wave_agent.run_page(self, script, routes)
        opened, buttons = got['result']
        self.assertTrue(opened, 'open where it is the action')
        self.assertIn('Get setup instructions', buttons)
        self.assertNotIn('Adopt host', buttons)
        posts = [r for r in got['requests'] if r['method'] == 'POST']
        self.assertEqual([(r['path'], r['body']) for r in posts], [('/api/agents/mon/setup-again', {'line': 'storageforge-agent-adopt l'})])
        self.assertIn('both ways', got['notes'][-1]['msg'])

    def test_a_start_with_no_manifest_says_to_save_plugins_as_an_error(self):
        a = test_wave_agent.agent('nas', 'stopped', mldsa_key='SHA256:x')
        said = 'the agent on nas has no manifest, so it runs nothing until its Plugins are saved: save its Plugins'
        routes = {'GET /api/agents': test_wave_agent.listing(a), 'POST /api/agents/nas/start': {'body': {'host': 'nas', 'state': 'running', 'warning': said}}}
        script = "await loadAgents(); await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Start')); for (let i = 0; i < 20 && !T.out.notes.length; i++) await T.settle();"
        got = test_wave_agent.run_page(self, script, routes)
        self.assertEqual(got['notes'][-1]['kind'], 'error', got['notes'])
        self.assertIn('runs nothing until its Plugins are saved', got['notes'][-1]['msg'])

    def test_a_stopped_agent_with_no_manifest_is_offered_its_plugins_as_its_line_says(self):
        """The line of a stopped agent left with no manifest names one step, saving its Plugins: the page offers them there, open, says
        that saving them starts it, and posts them as on a running agent. A stopped agent with a manifest in force is started first, as
        before: saving its Plugins would start it as a side effect."""
        said = ('set up again: nas ran a manifest this controller holds no copy of (sha256 ab, counter 4): the agent is enrolled with no manifest '
                'and runs nothing until its Plugins are saved. It is stopped, so nothing was applied: save its Plugins, which puts a manifest in '
                'place and starts it')
        nas = test_wave_agent.agent('nas', 'stopped', mldsa_key='SHA256:x', manifest_sha=None, detail=said)
        held = test_wave_agent.agent('web', 'stopped', mldsa_key='SHA256:y', manifest_sha='c' * 64)
        run = test_wave_agent.agent('run', 'running', mldsa_key='SHA256:z', manifest_sha='d' * 64)
        listing = {'body': {'agents': [nas, held, run], 'plugins': [{'name': 'heartbeat', 'note': 'beats', 'needs': {}}]}}
        routes = {'GET /api/agents': listing,
                  'POST /api/agents/nas/plugins': {'body': {'host': 'nas', 'state': 'running', 'counter': 5, 'mldsa': 'pinned-now'}}}
        script = ("await loadAgents(); const forms = (h) => T.hostButtons(h).filter((b) => b.textContent === 'Run these plugins');"
                  "const d = forms('nas')[0].parent.parent; const seen = {nas: forms('nas').length, web: forms('web').length, run: forms('run').length,"
                  " open: d.open, text: d.textContent}; d.all((e) => e.tagName === 'INPUT')[0].checked = true;"
                  "await T.submit(d.all((e) => e.tagName === 'FORM')[0]); return seen;")
        got = test_wave_agent.run_page(self, script, routes)
        seen = got['result']
        self.assertEqual((seen['nas'], seen['web'], seen['run']), (1, 0, 1), seen)
        self.assertTrue(seen['open'], 'open where it is the step the line names')
        self.assertIn('stopped: saving them puts a manifest in place and starts it', seen['text'])
        posts = [r for r in got['requests'] if r['method'] == 'POST']
        self.assertEqual([(r['path'], r['body']) for r in posts], [('/api/agents/nas/plugins', {'plugins': ['heartbeat']})])
        self.assertEqual(got['notes'][-1], {'msg': 'nas: plugins set (manifest 5).', 'kind': 'info'})

    def test_saving_plugins_that_pinned_nothing_is_no_plain_success(self):
        a = test_wave_agent.agent('nas', 'running', mldsa_key='SHA256:x')
        routes = {'GET /api/agents': {'body': {'agents': [a], 'plugins': [{'name': 'heartbeat', 'note': 'beats', 'needs': {}}]}},
                  'POST /api/agents/nas/plugins': {'body': {'host': 'nas', 'counter': 3, 'mldsa': 'old-agentctl', 'warning': 'set the agent up again'}}}
        script = ("await loadAgents(); const d = T.box.all((e) => e.tagName === 'DETAILS' && e.children[0].textContent === 'Plugins')[0];"
                  "await T.submit(d.all((e) => e.tagName === 'FORM')[0]);")
        got = test_wave_agent.run_page(self, script, routes)
        self.assertEqual((got['notes'][-1]['kind'], 'set the agent up again' in got['notes'][-1]['msg']), ('error', True))


class Commands(trust.Base):
    """`storageforge-index agent setup-again HOST [--line LINE]`."""

    def setUp(self):
        super().setUp()
        vault.Vault(self.db, self.conn, trust.SECRET).init()
        if dbfactory.PG:
            self.skipTest('drives a SQLite file through --db')
        self.args = ['--db', str(self.tmp / 'index.db')]
        self.enroll()
        deploy.set_access(self.conn, 'nas', 'ready', '', 'test')
        for f, value in (('agent_image', 'x'), ('image_signature', 'x'), ('agentctl_program', b'\x7fELF STORAGEFORGE-MLDSA87-V1')):
            p = mock.patch.object(sfagent, f, return_value=value)
            p.start()
            self.addCleanup(p.stop)

    def run_cli(self, *argv, stdin=''):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch('sys.stdin', io.StringIO(stdin)):
            code = cli.main(self.args + ['agent', *argv])
        return code, out.getvalue(), err.getvalue()

    def test_through_deploy_access(self):
        with mock.patch.object(sfagent, 'setup_again', return_value={'host': 'nas', 'state': 'running', 'mldsa_key': 'SHA256:pq', 'warning': None}) as s:
            code, out, _err = self.run_cli('setup-again', 'nas')
        self.assertEqual(code, 0)
        self.assertIn('Ed25519 + ML-DSA-87', out)
        self.assertIn('SHA256:pq', out)
        self.assertEqual(s.call_args.args[1], 'nas')
        with mock.patch.object(sfagent, 'setup_again', return_value={'host': 'nas', 'state': 'stopped', 'mldsa_key': None, 'warning': 'start it'}):
            code, _out, err = self.run_cli('setup-again', 'nas')
        self.assertEqual((code, 'warning: start it' in err), (1, True))
        code, _out, err = self.run_cli('setup-again', 'nas', '--line', 'x')
        self.assertEqual((code, 'no line to give' in err), (2, True))
        aside = {'outcome': 'set-aside', 'sha256': 'b' * 64, 'counter': 5}
        with mock.patch.object(sfagent, 'setup_again', return_value={'host': 'nas', 'state': 'running', 'mldsa_key': 'SHA256:pq', 'manifest': aside,
                                                                    'warning': 'nas ran a manifest this controller holds no copy of'}):
            code, out, err = self.run_cli('setup-again', 'nas')
        self.assertEqual(code, 1)
        self.assertIn(f'the manifest on the host: set-aside {"b" * 64} (counter 5)', out)
        self.assertIn('warning: nas ran a manifest', err)

    def test_a_start_with_no_manifest_says_so(self):
        with mock.patch.object(sfagent, 'lifecycle', return_value={'host': 'nas', 'state': 'running', 'warning': 'it runs nothing until its Plugins are saved'}):
            code, out, err = self.run_cli('start', 'nas')
        self.assertEqual((code, out.strip()), (0, 'nas: running'))
        self.assertIn('warning: it runs nothing until its Plugins are saved', err)

    def test_a_monitoring_only_host_takes_its_line(self):
        self.conn.execute("UPDATE agents SET mode = 'monitoring' WHERE host = 'nas'")
        code, _out, err = self.run_cli('setup-again', 'nas')
        self.assertEqual(code, 2)
        self.assertIn('--line', err)
        with mock.patch.object(agentmonitor, 'adopt_again', return_value={'host': 'nas', 'state': 'running', 'mldsa_key': 'SHA256:pq'}) as a:
            code, _out, _err = self.run_cli('setup-again', 'nas', '--line', '-', stdin='storageforge-agent-adopt l\n')
        self.assertEqual(code, 0)
        self.assertEqual(a.call_args.args[1:3], ('nas', 'storageforge-agent-adopt l\n'))
        with mock.patch.object(agentmonitor, 'adopt_again', side_effect=agentmonitor.MonitoringError('another machine')):
            code, _out, err = self.run_cli('setup-again', 'nas', '--line', 'l')
        self.assertEqual((code, 'another machine' in err), (2, True))


if __name__ == '__main__':
    unittest.main()
