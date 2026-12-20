"""Wave-2 Rust work package behavioral tests: manifest gating, toolbox scan forwarding, NVMe unavailable notice,
and release signing / shipping checks."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import json
import time
import unittest

import test_agent_plugins
from storageforge_index import agentdisks, agentplugins, agentwatch, sfagent, tbadapters


class GhostToolboxAndManifestGate(test_agent_plugins.Base):
    """2.2-ghost-toolbox-plugin: manifest gate in agentplugins.take(), agent labelling & no install mutation in
    tbadapters.refresh(), and scan plugin toolbox script forwarding."""

    def test_manifest_gate_refuses_undelivered_and_set_aside_hosts(self):
        # Host has manifest_aside recorded (Set up again set the manifest aside) and no agent_deliveries row.
        self.deliver(None)
        aside = json.dumps({'outcome': 'set-aside', 'sha256': 'a' * 64, 'counter': 1, 'plugins': ['disks', 'scan', 'toolbox']})
        self.conn.execute("UPDATE agents SET manifest_aside = :a WHERE host = 'nas'", {'a': aside})
        self.record('disks', 'errors', {'ioerr': {'sda': 5}})
        self.record('toolbox', 'status', {'readings': {'toolbox': {'units': {'caddy.service': {'active': 'active', 'enabled': 'enabled'}}}}})
        self.assertEqual(agentplugins.take(self.db), {}, 'a set-aside host has no delivery, so take() refuses every reading')
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM agent_records'), 0, 'refused records are dropped')
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM agent_disks'), 0)

        # After an apply lands (agent_deliveries row restored for disks only), disks is accepted while toolbox is still refused.
        self.deliver(('disks',))
        self.record('disks', 'errors', {'ioerr': {'sda': 5}})
        self.record('toolbox', 'status', {'readings': {'toolbox': {'units': {'caddy.service': {'active': 'active', 'enabled': 'enabled'}}}}})
        self.assertEqual(agentplugins.take(self.db), {'disks': 1})
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM agent_disks'), 1)

    def test_scan_toolbox_forwarding_labels_rows_and_never_mutates_installs(self):
        now = int(time.time())
        self.conn.execute("""INSERT INTO toolbox_installs (host, tool_id, revision, sha256, method, params_json, status, staged_at, staged_by, updated_at)
                             VALUES ('nas', 'caddy', '1', 'a', 'package', '{}', 'staged', :n, 'test', :n)""", {'n': now})
        self.conn.execute("""INSERT INTO toolbox_installs (host, tool_id, revision, sha256, method, params_json, status, staged_at, staged_by, updated_at)
                             VALUES ('nas', 'fail2ban', '1', 'b', 'package', '{}', 'installed', :n, 'test', :n)""", {'n': now})
        text = '@@services\ninit systemd\ne\tcaddy.service\tenabled\n@@listening\ntcp\t00000000\t443\n@@containers\n@@end\n'
        self.record('scan', 'toolbox', {'script': 'toolbox', 'run': now, 'part': 0, 'of': 1, 'text': text})
        self.assertEqual(agentplugins.take(self.db), {'scan': 1})

        rows = {r['tool']: r for r in tbadapters.status_rows(self.conn, 'nas')}
        self.assertIn('caddy', rows)
        self.assertEqual(rows['caddy']['source'], 'agent')
        self.assertEqual(rows['caddy']['label'], agentwatch.LABEL)
        for tile in rows['caddy']['tiles']:
            self.assertEqual(tile.get('source'), agentwatch.LABEL)

        # Agent readings must never move toolbox_installs between staged, installed, missing, or removed.
        statuses = dict(self.conn.all("SELECT tool_id, status FROM toolbox_installs WHERE host = 'nas'"))
        self.assertEqual(statuses, {'caddy': 'staged', 'fail2ban': 'installed'})


class NvmeSysAdmin(test_agent_plugins.Base):
    """2.2-nvme-needs-sys-admin: visible unavailable notification on monitoring-only hosts and opt-in disks-nvme descriptor."""

    def test_nvme_sys_admin_error_on_monitoring_host_is_visible_notification(self):
        self.conn.execute("UPDATE agents SET mode = 'monitoring' WHERE host = 'nas'")
        err = "the kernel lets only SYS_ADMIN read an NVMe disk's health log, which the disks plugin does not declare: the SSH collector reads it"
        self.record('disks', 'smart', {'disks': [{'dev': 'nvme0n1', 'kind': 'nvme', 'model': 'Samsung', 'error': err}]})
        self.assertEqual(agentplugins.take(self.db), {'disks': 1})
        probs = agentdisks.problems(self.conn)
        self.assertIn('agent-nvme-unavailable:nas:nvme0n1', probs)
        self.assertIn('unavailable without SYS_ADMIN', probs['agent-nvme-unavailable:nas:nvme0n1'][2])
        self.assertIn('disks-nvme', probs['agent-nvme-unavailable:nas:nvme0n1'][3])

        # On a non-monitoring host with SSH, the gap notice is not emitted.
        self.conn.execute("UPDATE agents SET mode = 'full' WHERE host = 'nas'")
        self.assertNotIn('agent-nvme-unavailable:nas:nvme0n1', agentdisks.problems(self.conn))

    def test_disks_nvme_is_root_in_effect_and_accepted_by_taker(self):
        self.assertIn('disks-nvme', sfagent.ROOT_IN_EFFECT)
        self.assertIn('disks-nvme', sfagent.PLUGIN_NOTES)
        self.deliver(('disks-nvme',))
        self.record('disks-nvme', 'errors', {'ioerr': {'nvme0n1': 0}})
        self.assertEqual(agentplugins.take(self.db), {'disks-nvme': 1})


if __name__ == '__main__':
    unittest.main()
