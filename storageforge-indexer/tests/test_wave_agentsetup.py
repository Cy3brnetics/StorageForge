"""Agents enrolled under v0.6.11 get a working path to post-quantum signatures (pm-upgrade-1, pm-sigseam-1, pm-inventory-6), and
accepting an agent's changed ML-DSA-87 key is bound to the key the admin was shown (pm-sigseam-3).

The state v0.6.11 left behind: its setup pinned the controller's Ed25519 key alone in controller_signers, there is no pq_verifiers
row (migration 082 came after it), no ML-DSA-87 key is pinned for the agent, and its storageforge-agentctl answers apply without an
mldsa_public field at all (agent/src/bin/agentctl.rs:471 at v0.6.11). UpgradeFrom0611 makes that state with the real programs of
this tree and a stand-in for the old program's answer (the field taken out); RealV0611 runs the real v0.6.11 storageforge-agentctl and
agent, built from `git archive v0.6.11` with this run's release key, where STORAGEFORGE_TEST_V0611_AGENT names the folder they are in.
"""
import base64
import contextlib
import io
import json
import os
import shutil
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import mldsa

import dbfactory
import test_agent
import test_agent_trust as trust
import test_wave_agent
from storageforge_index import agentmonitor, agenttunnel, agentwatch, cli, cryptoinventory, deploy, permissions, pqsign, sfagent, vault

# v0.6.11's storageforge-agentctl answer to apply, field for field (agentctl.rs:471 at the tag): no mldsa_public key at all
V0611_APPLY = {'ok': True, 'counter': 2, 'manifest': 'a' * 64, 'runtime': 'docker', 'plugins': [], 'needs': {}, 'tunnel': None}


def raw(key) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def b64(key) -> str:
    return pqsign.public_b64(raw(key))


def fp(key) -> str:
    return pqsign.fingerprint(raw(key))


def inventory(conn) -> dict:
    return {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(conn))}


@unittest.skipUnless(shutil.which('cargo'), 'needs cargo to build the agent (CI builds it)')
class UpgradeFrom0611(test_agent.Base):
    """The real storageforge-agentctl and agent of this tree, on a host put in the state v0.6.11 left: apply is refused before it
    sends anything, Set up again (through deploy access, or from the line of a setup run by hand) pins both ML-DSA-87 keys and keeps
    the agent's identity, and an answer with no mldsa_public is said, never a plain success."""

    def setUp(self):
        super().setUp()
        self.old, self.sent = False, []
        inner_send, inner_run = sfagent._send, deploy.run

        def send(v, conn, name, req, timeout):
            self.sent.append(req)
            rc, out, err = inner_send(v, conn, name, req, timeout)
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

    def v0611(self) -> dict:
        self.install()
        self.signers().write_text(sfagent.signers_line(self.keys()[0]) + '\n')
        self.conn.execute("DELETE FROM pq_verifiers WHERE kind = 'agent' AND host = 'nas'")
        self.conn.execute("UPDATE agents SET mldsa_key = NULL, mldsa_pending = NULL WHERE host = 'nas'")
        self.old = True
        return sfagent.get(self.conn, 'nas')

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

    def test_a_stopped_agent_is_set_up_again_and_stays_stopped(self):
        before = self.v0611()
        sfagent.lifecycle(self.db, 'nas', 'stop', 'test')
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual(got['state'], 'stopped')
        self.assertIn('start it, then save its Plugins', got['warning'])
        self.assertEqual(pqsign.pinned(self.conn, 'agent', 'nas')['mode'], 'required')
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual((row['state'], row['fingerprint'], row['detail']), ('stopped', before['fingerprint'], ''))
        self.assertFalse(sfagent.lifecycle(self.db, 'nas', 'status', 'test')['running'])

    def test_a_host_that_pinned_another_controller_is_refused_with_the_setups_words(self):
        before = self.v0611()
        self.signers().write_text('controller namespaces="storageforge-agentctl,storageforge-agent-manifest" ssh-ed25519 AAAAanother\n')
        with self.assertRaisesRegex(sfagent.AgentError, 'another controller pinned'):
            sfagent.setup_again(self.db, 'nas', 'test')
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual((row['state'], row['fingerprint']), ('running', before['fingerprint']), 'still enrolled, as it was')
        self.assertTrue(row['detail'].startswith('set up again:'), row['detail'])
        self.assertIsNone(pqsign.pinned(self.conn, 'agent', 'nas'), 'nothing recorded')
        self.assertIn('ACCEPT=no', self.setups[-1][1], 'never accepts a new key')
        self.assertIn(('agent.setup-again', 'failed'), self.audit())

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
        setup = agentmonitor.setup(self.db, 'nas')
        p = self.host.run_setup(setup['script'], self.program)
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.old = False
        line = p.stdout.decode().splitlines()[-1]
        self.assertTrue(line.startswith(f'storageforge-agent-adopt {test_agent.MACHINE} ssh-ed25519 {key} mldsa87='), line)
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
        self.assertEqual(detail['how'], 'adopt-line')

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


@unittest.skipUnless(shutil.which('cargo') and os.environ.get('STORAGEFORGE_TEST_V0611_AGENT'),
                     'needs STORAGEFORGE_TEST_V0611_AGENT: the folder of v0.6.11\'s storageforge-agentctl and storageforge-agent, built from '
                     '`git archive v0.6.11` with STORAGEFORGE_RELEASE_SIGNERS=target/agent-test/release_signers')
class RealV0611(test_agent.Base):
    """The real programs of v0.6.11 on the host, enrolled as that release enrolled them, then the controller of this tree."""

    def setUp(self):
        super().setUp()
        old = Path(os.environ['STORAGEFORGE_TEST_V0611_AGENT'])
        self.new_program = self.program
        self.program = (old / 'storageforge-agentctl').read_bytes()
        shutil.copy(old / 'storageforge-agentctl', self.tmp / 'agentdir/x86_64/storageforge-agentctl')
        folder = self.tmp / 'v0611'
        folder.mkdir()
        (folder / 'storageforge-agent').symlink_to(old / 'storageforge-agent')
        with mock.patch.object(test_agent, 'build', return_value=folder):
            self.host.runtime('docker')          # the runtime starts v0.6.11's agent

    def test_the_real_old_programs_are_refused_apply_and_set_up_again_in_place(self):
        self.assertFalse(sfagent.knows_mldsa(self.program))
        # enrolled as v0.6.11 enrolled it: that controller had no refusal of an old program
        with mock.patch.object(sfagent, 'old_agentctl', return_value=False):
            self.install()
        self.conn.execute("DELETE FROM pq_verifiers WHERE kind = 'agent' AND host = 'nas'")
        before = sfagent.get(self.conn, 'nas')
        self.assertIsNone(before['mldsa_key'])
        self.assertEqual((self.host.root / 'etc/storageforge-agent/controller_signers').read_text(), sfagent.signers_line(self.keys()[0]) + '\n')
        # this tree's release: its storageforge-agentctl and its agent image
        shutil.copy(self.out / 'storageforge-agentctl', self.tmp / 'agentdir/x86_64/storageforge-agentctl')
        self.host.runtime('docker')
        with self.assertRaises(sfagent.AgentError) as cm:
            sfagent.apply(self.db, 'nas', [], actor='test')
        self.assertEqual(cm.exception.code, 'setup-again')
        # what the old program answers an apply, had it been sent: no ML-DSA-87 key, said as such
        with mock.patch.object(sfagent, 'old_agentctl', return_value=False):
            got = sfagent.apply(self.db, 'nas', [], actor='test')
        self.assertEqual(got['mldsa'], 'old-agentctl', got)
        got = sfagent.setup_again(self.db, 'nas', 'test')
        self.assertEqual((got['mldsa'], got['warning']), ('pinned-now', None), got)
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual((row['public_key'], row['fingerprint']), (before['public_key'], before['fingerprint']))
        self.assertEqual(self.host.agentctl().read_bytes(), self.new_program)
        self.assertEqual(pqsign.pinned(self.conn, 'agent', 'nas')['mode'], 'required')
        self.assertIsNotNone(row['mldsa_key'])


class Texts(trust.Base):
    """Every piece of advice names the action that works, and tells an old storageforge-agentctl from a key not reported yet."""

    def setUp(self):
        super().setUp()
        vault.Vault(self.db, self.conn, trust.SECRET).init()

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
        self.conn.execute("UPDATE agents SET state = 'running', fingerprint = 'SHA256:nas', mode = 'monitoring' WHERE host = 'nas'")
        got = self.client('root').post('/api/agents/nas/setup-again', json={})
        self.assertEqual((got.status_code, got.get_json()['code']), (400, 'line'))
        with mock.patch.object(agentmonitor, 'adopt_again', return_value={'host': 'nas', 'state': 'running', 'mldsa_key': 'SHA256:pq'}) as adopt:
            got = self.client('keeper').post('/api/agents/nas/setup-again', json={'line': 'storageforge-agent-adopt x'})
        self.assertEqual(got.status_code, 200, got.get_json())
        self.assertEqual(adopt.call_args.args[1:3], ('nas', 'storageforge-agent-adopt x'))
        self.assertEqual(self.started, [])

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
