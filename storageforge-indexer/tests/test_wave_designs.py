"""Wave-2 `designs` behavioral tests: planner blueprint round-trip (3.6-blueprint-fields),
engine-specific pool levels/Btrfs metadata/calculator (3.6-btrfs-fs-level), pool adoption
(3.6-adopt-pools), and mapdesign/notifyview contracts."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from storageforge_index import changes, fromdesign, steps_md
from storageforge_index.db import Database

ROOT = Path(__file__).resolve().parent.parent
PLANNER_JS = ROOT / 'storageforge_index' / 'static' / 'planner.js'
INDEX_HTML = ROOT / 'storageforge_index' / 'static' / 'index.html'
NOTIFY_JS = ROOT / 'storageforge_index' / 'static' / 'notifyview.js'


def run_planner_node(snippet: str):
    """Evaluate `snippet` in Node with planner.js's pure functions loaded in a minimal DOM stub."""
    node = shutil.which('node')
    if not node:
        raise unittest.SkipTest('node is not on PATH')
    harness = r"""
const fs = require('fs');
const vm = require('vm');
const noop = () => {};
const fakeEl = () => ({
  hidden: false, value: '', textContent: '', innerHTML: '', className: '',
  dataset: {}, style: {}, options: [],
  addEventListener: noop, removeEventListener: noop,
  append: noop, replaceChildren: noop, remove: noop,
  querySelector: () => null, querySelectorAll: () => [],
  classList: { toggle: noop, add: noop, remove: noop },
});
const ctx = {
  console, Math, Date, JSON, Number, String, Boolean, Array, Object, Set, Map, RegExp, Error,
  parseInt, parseFloat, isNaN, isFinite, encodeURIComponent, decodeURIComponent,
  URLSearchParams, setTimeout: () => 0, clearTimeout: noop,
  localStorage: { getItem: () => null, setItem: noop, removeItem: noop },
  location: { hash: '', pathname: '/planner', href: 'http://localhost/planner' },
  history: { pushState: noop, replaceState: noop },
  document: {
    getElementById: fakeEl, querySelector: fakeEl, querySelectorAll: () => [],
    createElement: fakeEl, addEventListener: noop, fonts: null,
  },
  window: null,
  addEventListener: noop,
  sfUnsaved: noop, sfMe: () => Promise.resolve({ username: '', permissions: [] }),
  sfRecall: (_k, def) => def, sfStash: noop, sfNode: (tag, attrs, ...children) => {
    const e = fakeEl();
    e.tag = tag; e.attrs = attrs || {}; e.children = children;
    e.add = (opt) => e.options.push(opt);
    return e;
  },
  sfModal: (body) => { ctx._lastModal = body; return { close: noop }; },
  sfParseHash: () => ({ legacy: false, parts: [], q: new URLSearchParams() }),
  sfFormatHash: () => '', sfPushHash: noop, sfReplaceHash: noop,
  confirmDialog: () => Promise.resolve(true), fmtTime: () => '',
  api: () => Promise.resolve({ json: () => Promise.resolve({}) }),
  Option: function(text, value) { this.text = text; this.value = value ?? text; },
  crypto: { randomUUID: () => '00000000-0000-0000-0000-000000000001' },
};
ctx.window = ctx;
vm.createContext(ctx);
const src = fs.readFileSync(process.argv[1], 'utf8');
// Trim the top-level boot tail after `whoAmI().then` so no async boot timers run
const cut = src.indexOf('whoAmI().then(');
vm.runInContext(cut > 0 ? src.slice(0, cut) : src, ctx, { filename: 'planner.js' });
Promise.resolve(vm.runInContext('(() => {' + process.argv[2] + '})()', ctx))
  .then(r => process.stdout.write(JSON.stringify(r)))
  .catch(e => { console.error(e); process.exit(1); });
"""
    proc = subprocess.run([node, '-e', harness, str(PLANNER_JS), snippet], capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        raise AssertionError(f'node failed: {proc.stderr or proc.stdout}')
    return json.loads(proc.stdout)


class PlannerBlueprintAndBtrfs(unittest.TestCase):
    def test_partition_btrfs_profile_survives_blueprint_roundtrip(self):
        got = run_planner_node(r"""
            const bp = {
              apiVersion: 'storageforge/v1', kind: 'StorageBlueprint',
              metadata: { host: 'nas', identifiers: 'UUID' },
              devices: [{
                dev: '/dev/sda', model: 'Test', serial: 'S1', bus: 'SATA', media: 'hdd', tier: 'mass',
                sizeBytes: 1e12, sector: { logical: 512, physical: 4096 }, table: 'gpt',
                partitions: [{
                  id: 'sda1', num: 1, uuid: '1111', startBytes: 1048576, sizeBytes: 5e11,
                  fs: 'btrfs', label: 'data', mount: '/srv', options: ['noatime'],
                  btrfsProfile: 'raid1/raid1', flag: 'raid', mkfs: 'nodesize=16384', pass: 0, encrypted: 'luks2',
                }],
              }],
              pools: [], remotes: [], links: [], exports: [], protection: [],
            };
            S = fromBlueprint(bp);
            const out = blueprint();
            return { part: out.devices[0].partitions[0] };
        """)
        part = got['part']
        self.assertEqual(part.get('btrfsProfile'), 'raid1/raid1')
        self.assertEqual(part.get('flag'), 'raid')
        self.assertEqual(part.get('mkfs'), 'nodesize=16384')
        self.assertEqual(part.get('pass'), 0)
        self.assertEqual(part.get('encrypted'), 'luks2')

    def test_pool_levels_match_backend_and_defaults_produce_no_by_hand(self):
        got = run_planner_node(r"""
            return { levels: POOL_LEVELS, defaults: POOL_DEFAULT_LEVEL };
        """)
        self.assertEqual(got['levels']['btrfs'], changes.PROFILES)
        self.assertEqual(got['levels']['mdadm'], steps_md.LEVELS)
        self.assertIn(got['defaults']['btrfs'], changes.PROFILES)
        self.assertIn(got['defaults']['mdadm'], steps_md.LEVELS)

        # Verify default btrfs and mdadm pools plan cleanly with zero by-hand entries
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        db = Database(str(tmp / 'idx.db'))
        conn = db.connect()
        self.addCleanup(conn.close)
        db.migrate(conn)
        inv = {'lsblk': {'blockdevices': [{'name': d, 'type': 'disk', 'size': 10**12} for d in ('sda', 'sdb', 'sdc', 'sdd')]}}
        conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json, last_scanned_at) VALUES ('nas', 'nas', 'scan', :inv, 1)", {'inv': json.dumps(inv)})
        bp = {
            'apiVersion': 'storageforge/v1', 'kind': 'StorageBlueprint',
            'metadata': {'host': 'nas', 'identifiers': 'UUID'},
            'devices': [
                {'dev': '/dev/sda', 'sizeBytes': 10**12, 'table': 'gpt', 'member': 'bpool', 'partitions': []},
                {'dev': '/dev/sdb', 'sizeBytes': 10**12, 'table': 'gpt', 'member': 'bpool', 'partitions': []},
                {'dev': '/dev/sdc', 'sizeBytes': 10**12, 'table': 'gpt', 'member': 'md0', 'partitions': []},
                {'dev': '/dev/sdd', 'sizeBytes': 10**12, 'table': 'gpt', 'member': 'md0', 'partitions': []},
            ],
            'pools': [
                {'name': 'bpool', 'type': 'btrfs', 'level': got['defaults']['btrfs'], 'fs': 'btrfs', 'mount': '/mnt/bpool', 'members': ['sda', 'sdb']},
                {'name': 'md0', 'type': 'mdadm', 'level': got['defaults']['mdadm'], 'fs': 'ext4', 'mount': '/mnt/md0', 'members': ['sdc', 'sdd']},
            ],
            'remotes': [], 'links': [], 'exports': [], 'protection': [],
        }
        planned = fromdesign.plan(conn, bp)
        self.assertEqual(planned['manual'], [], f'unexpected by-hand entries: {planned["manual"]}')
        self.assertTrue(planned['tasks'])

    def test_btrfs_calculator_maps_dup_raid1c4_raid5_raid6(self):
        got = run_planner_node(r"""
            const sizes = [4e12, 4e12, 4e12, 4e12];
            const out = {};
            for (const lvl of ['single', 'dup', 'raid1', 'raid1c3', 'raid1c4', 'raid5', 'raid6']) {
              const r = calcEngine({ layout: 'btrfs-' + lvl, sizes, width: 4, recordsize: 131072, ashift: 12, fill: 0.7, speed: 180, ure: 1e-15, fs: 'btrfs', reserve: true, virt: 0 });
              out[lvl] = { usable: r.usable, parity: r.parity, tol: r.tol };
            }
            return out;
        """)
        self.assertLess(got['dup']['usable'], got['single']['usable'])
        self.assertEqual(got['dup']['tol'], 0)
        self.assertEqual(got['raid1c4']['tol'], 3)
        self.assertLess(got['raid1c4']['usable'], got['raid1c3']['usable'])
        self.assertEqual(got['raid5']['tol'], 1)
        self.assertEqual(got['raid6']['tol'], 2)
        self.assertLess(got['raid6']['usable'], got['raid5']['usable'])

    def test_adopt_pool_copies_pool_and_adopts_member_disks(self):
        got = run_planner_node(r"""
            DOC.host = 'nas';
            // Draft initially has no md0 and is missing disk sdb
            S = fromBlueprint({
              apiVersion: 'storageforge/v1', kind: 'StorageBlueprint',
              metadata: { host: 'nas', identifiers: 'UUID' },
              devices: [{ dev: '/dev/sda', sizeBytes: 2e12, table: 'gpt', partitions: [] }],
              pools: [], remotes: [], links: [], exports: [], protection: [],
            });
            const scannedBp = {
              apiVersion: 'storageforge/v1', kind: 'StorageBlueprint',
              metadata: { host: 'nas', identifiers: 'UUID' },
              devices: [
                { dev: '/dev/sda', sizeBytes: 2e12, table: 'gpt', member: 'md0', partitions: [] },
                { dev: '/dev/sdb', sizeBytes: 2e12, table: 'gpt', member: 'md0', partitions: [] },
              ],
              pools: [{ name: 'md0', type: 'mdadm', level: 'raid1', fs: 'ext4', mount: '/mnt/md0', members: ['sda', 'sdb'] }],
              remotes: [], links: [], exports: [], protection: [],
            };
            api = () => Promise.resolve({ json: () => Promise.resolve({ blueprint: scannedBp }) });
            return adoptScanObject().then(() => {
              const kids = window._lastModal.children;
              const sel = kids.find(c => c && c.tag === 'select');
              const applyBtn = kids.find(c => c && c.tag === 'button' && c.children[0] === 'Adopt into draft');
              const idx = sel.options.findIndex(o => o.text === 'Pool · md0');
              sel.value = String(idx);
              applyBtn.onclick();
              return { options: sel.options.map(o => o.text), bp: blueprint() };
            });
        """)
        self.assertIn('Pool · md0', got['options'])
        bp = got['bp']
        self.assertEqual([p['name'] for p in bp['pools']], ['md0'])
        self.assertEqual(sorted(d['dev'] for d in bp['devices']), ['/dev/sda', '/dev/sdb'])
        self.assertTrue(all(d['member'] == 'md0' for d in bp['devices']))
        self.assertEqual(sorted(bp['pools'][0]['members']), ['sda', 'sdb'])


class NotifyViewMarkup(unittest.TestCase):
    def test_history_has_dedicated_kind_select(self):
        html = INDEX_HTML.read_text()
        js = NOTIFY_JS.read_text()
        self.assertIn('id="nt-hkind"', html)
        self.assertIn('NT.hkind', js)


if __name__ == '__main__':
    unittest.main()
