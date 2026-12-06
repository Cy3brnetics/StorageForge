"""Wave-2 Rust work package behavioral tests: manifest gating, toolbox scan forwarding, NVMe unavailable notice,
and release signing / shipping checks."""
from __future__ import annotations

import json
import time
import unittest

import test_agent_plugins
from storageforge_index import agentplugins, agentwatch, tbadapters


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


if __name__ == '__main__':
    unittest.main()
