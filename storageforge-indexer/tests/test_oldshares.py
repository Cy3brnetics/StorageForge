"""Removing an old share from a host's own config (oldshares.py): an /etc/exports line or an smb.conf section the controller did not
write, which a scan found. The owner asked for it on 2026-12-12: "also delete share option so you can remove old shares".

The removal script runs here against copies of an exports file and an smb.conf in a temporary folder (SF_CONF_ROOT), with
stand-ins for exportfs, systemctl and testparm on PATH: it never reads or writes this machine's own config."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_tasks import Fleet

from storageforge_index import blueprint, graph, oldshares, server, shares, users
from signin import sign_in

PW = 'a long enough password'
EXPORTS = ('# the old NAS shares\n'
           '/srv/old 10.0.0.0/24(rw,sync) \\\n'
           '    10.0.0.9(ro)\n'
           '"/srv/my share" *(ro)\n'
           '/srv/keep\thost(rw)\n')
SMB = ('[global]\n   workgroup = W\n\n'
       '[Old]\n   path = /srv/old\n   read only = no\n\n'
       '# the one we keep\n[keep]\n   path = /k\n')
INVENTORY = {
    'nfs': '/srv/old\t10.0.0.0/24(rw,sync)\n/srv/old\t10.0.0.9(ro)\n/srv/my\\040share\t*(ro)\n/srv/keep\thost(rw)\n/tank/z\t*(rw)\n',
    'smb': '[global]\n\tworkgroup = W\n[Old]\n\tpath = /srv/old\n[keep]\n\tpath = /k\n[Inc]\n\tpath = /inc\n',
    'configs': {'files': {'/etc/exports': EXPORTS, '/etc/exports.d/zfs.exports': '/tank/z *(rw)\n',
                          '/etc/samba/smb.conf': SMB, '/etc/samba/more.conf': '[Inc]\n path = /inc\n'},
                'unreadable': []},
}


class Old(Fleet):
    """nas (test_tasks.Fleet) with a scan that found its own exports and smb.conf."""

    def setUp(self):
        super().setUp()
        self.inventory(INVENTORY)

    def inventory(self, inv):
        self.conn.execute("UPDATE hosts SET inventory_json = :i WHERE hostname = 'nas'", {'i': json.dumps(inv)})

    def design(self):
        return graph.stored_blueprint(self.conn, 'nas')

    def queue(self, *shares_in, actor='test'):
        return oldshares.queue(self.db, self.conn, 'nas', list(shares_in), actor)


NFS_OLD = {'protocol': 'NFS', 'name': '/srv/old', 'path': '/srv/old'}
SMB_OLD = {'protocol': 'SMB', 'name': 'Old', 'path': '/srv/old'}


class Listing(Old):
    def test_each_share_in_the_hosts_own_config_says_whether_it_can_go(self):
        got = {(x['protocol'], x['name']): x for x in oldshares.listing(self.conn, 'nas')['shares']}
        old = got[('NFS', '/srv/old')]
        self.assertTrue(old['removable'])
        self.assertEqual(old['edits'], [{'file': '/etc/exports', 'old': ['/srv/old 10.0.0.0/24(rw,sync) \\', '    10.0.0.9(ro)'], 'new': []}])
        self.assertTrue(got[('NFS', '/srv/my share')]['removable'])
        self.assertFalse(got[('NFS', '/tank/z')]['removable'])
        self.assertIn('sharenfs', got[('NFS', '/tank/z')]['reason'])
        self.assertEqual(got[('SMB', 'Old')]['edits'][0]['old'], ['[Old]', '   path = /srv/old', '   read only = no'])
        self.assertIn('/etc/samba/more.conf', got[('SMB', 'Inc')]['reason'])          # a file smb.conf includes is not edited
        self.assertFalse(any(x['queued'] for x in got.values()))

    def test_a_scan_that_did_not_copy_the_files_says_so(self):
        self.inventory({**INVENTORY, 'configs': {'files': {}, 'unreadable': ['/etc/exports']}})
        got = {x['name']: x for x in oldshares.listing(self.conn, 'nas')['shares']}
        self.assertIn('could not read /etc/exports', got['/srv/old']['reason'])
        self.inventory({k: v for k, v in INVENTORY.items() if k != 'configs'})
        got = {x['name']: x for x in oldshares.listing(self.conn, 'nas')['shares']}
        self.assertIn('did not copy the host\'s config files', got['Old']['reason'])

    def test_a_share_in_the_design_is_not_listed(self):
        shares.save_export(self.db, self.conn, 'nas', {'protocol': 'NFSv4.2', 'path': '/srv/old', 'rules': [{'clients': '*', 'options': 'ro'}]},
                           None, 'test', NFS_OLD, takeover=True)
        names = [x['name'] for x in oldshares.listing(self.conn, 'nas')['shares']]
        self.assertNotIn('/srv/old', names)
        self.assertIn('Old', names)
        with self.assertRaises(ValueError):
            self.queue(NFS_OLD)
        with self.assertRaises(LookupError):
            oldshares.listing(self.conn, 'nowhere')


class Queue(Old):
    def test_removing_puts_the_exact_lines_in_the_design(self):
        before = shares.design_hash(self.conn, 'nas')
        res = self.queue(NFS_OLD, SMB_OLD)
        self.assertEqual(res['queued'], [NFS_OLD, SMB_OLD])
        bp = self.design()
        [nfs, smb] = bp['share_removals']
        self.assertEqual(nfs['by'], 'test')
        self.assertEqual(oldshares._dec(nfs['edits'][0]['old']).pop(0), '/srv/old 10.0.0.0/24(rw,sync) \\')
        blueprint.check_text(bp)                     # a quote or a tab of a line never reaches the design as it is
        self.assertIn('nas', shares.designed_hosts(self.conn))
        self.assertNotEqual(shares.design_hash(self.conn, 'nas'), before)
        listed = {x['name']: x for x in oldshares.listing(self.conn, 'nas')['shares']}
        self.assertTrue(listed['/srv/old']['queued'] and listed['Old']['queued'])
        self.assertEqual(listed['Old']['edits'][0]['old'][0], '[Old]')
        notes = [x['text'] for x in shares.check(self.conn, 'nas')['items'] if x['level'] == 'note']
        self.assertIn('deploying removes the old share NFS /srv/old from the host\'s own /etc/exports (after a backup)', notes)

    def test_the_script_shows_and_carries_it(self):
        self.queue(NFS_OLD, {'protocol': 'NFS', 'name': '/srv/my share', 'path': '/srv/my share'}, SMB_OLD)
        text = shares.script(self.conn, 'nas')
        self.assertIn('#   remove NFS /srv/old from /etc/exports (the host\'s own config)', text)
        self.assertIn('#   remove SMB Old from /etc/samba/smb.conf', text)
        self.assertIn("RS_KEY=(/srv/old '/srv/my share' Old)", text)
        self.assertIn("RE_OLD=('/srv/old 10.0.0.0/24(rw,sync) \\\n    10.0.0.9(ro)' '\"/srv/my share\" *(ro)'", text)
        self.assertIn('    remove_old; take_over; server_nfs; server_smb\n', text)
        check = subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True)
        self.assertEqual(check.returncode, 0, check.stderr)

    def test_all_or_nothing_and_once(self):
        with self.assertRaises(ValueError):                                   # ZFS's own file: refused, and the good one with it
            self.queue(NFS_OLD, {'protocol': 'NFS', 'name': '/tank/z', 'path': '/tank/z'})
        self.assertNotIn('share_removals', self.design() or {})
        with self.assertRaises(LookupError):                                  # not found by the scan
            self.queue({'protocol': 'NFS', 'path': '/srv/never'})
        with self.assertRaises(ValueError):                                   # only NFS can lose some clients
            self.queue({**SMB_OLD, 'clients': ['x']})
        with self.assertRaises(ValueError):
            self.queue({**NFS_OLD, 'clients': ['a b']})
        with self.assertRaises(ValueError):
            self.queue()
        self.queue(NFS_OLD)
        with self.assertRaises(ValueError):                                   # once is enough
            self.queue(NFS_OLD)

    def test_some_clients_of_an_export(self):
        self.queue({**NFS_OLD, 'clients': ['10.0.0.9']})
        [r] = self.design()['share_removals']
        self.assertEqual(r['clients'], ['10.0.0.9'])
        self.assertEqual(oldshares._dec(r['edits'][0]['new']), ['/srv/old 10.0.0.0/24(rw,sync)'])
        self.assertIn("RS_WHOLE=(0)", shares.script(self.conn, 'nas'))
        with self.assertRaises(ValueError):                                   # a client the line does not have
            self.queue({'protocol': 'NFS', 'path': '/srv/keep', 'clients': ['nobody']})

    def test_keep_it_after_all(self):
        self.queue(NFS_OLD, SMB_OLD)
        res = oldshares.unqueue(self.db, self.conn, 'nas', {'protocol': 'NFS', 'path': '/srv/old'})
        self.assertEqual(res['kept']['path'], '/srv/old')
        self.assertEqual([r['name'] for r in self.design()['share_removals']], ['Old'])
        oldshares.unqueue(self.db, self.conn, 'nas', SMB_OLD)
        self.assertNotIn('share_removals', self.design())
        with self.assertRaises(LookupError):
            oldshares.unqueue(self.db, self.conn, 'nas', SMB_OLD)

    def test_taking_it_over_instead_drops_the_removal(self):
        self.queue(NFS_OLD, SMB_OLD)
        shares.save_export(self.db, self.conn, 'nas', {'protocol': 'SMB3', 'name': 'Old', 'path': '/srv/old', 'clients': 'gabe'},
                           None, 'test', SMB_OLD, takeover=True)
        self.assertEqual([r['name'] for r in self.design()['share_removals']], ['/srv/old'])

    def test_a_new_share_of_the_same_path_is_not_shared_twice(self):
        graph.store_blueprint(self.conn, blueprint.from_index(self.conn, 'nas'))     # a design saved with the scan's shares in it
        e = {'protocol': 'NFSv4.2', 'path': '/srv/old', 'rules': [{'clients': '10.0.0.0/24', 'options': 'rw'}]}
        crit = lambda: [x['text'] for x in shares.validate(self.conn, 'nas', e)['items'] if x['level'] == 'crit']  # noqa: E731
        self.assertTrue(any('already shares this in its own config' in t for t in crit()))
        self.queue(NFS_OLD)
        self.assertFalse(any('already shares this in its own config' in t for t in crit()))

    def test_a_deploy_that_ran_them_drops_them_and_stays_in_sync(self):
        self.queue(NFS_OLD)
        ran = oldshares.for_hash(self.design())
        after = shares.design_hash(self.conn, 'nas', ran)
        self.queue(SMB_OLD)                                                   # queued while the deploy ran: stays
        oldshares.prune(self.conn, 'nas', ran)
        self.assertEqual([r['name'] for r in self.design()['share_removals']], ['Old'])
        oldshares.prune(self.conn, 'nas', oldshares.for_hash(self.design()))
        self.assertNotIn('share_removals', self.design())
        self.assertEqual(shares.design_hash(self.conn, 'nas'), after)       # what the deploy recorded is what the design is now

    def test_a_server_run_that_ended_well_drops_them_and_the_design_is_deployed(self):
        self.queue(NFS_OLD)
        items = shares.deploy_items(self.db, self.conn, 'nas', 'apply', 'test')
        [srv] = [x for x in items if x['host'] == 'nas']
        self.assertIn("RS_KEY=(/srv/old)", srv['script'])
        srv['on_ok']({'status': 'failed'})                                   # a conflict: it stays, to be run again
        self.assertEqual(len(self.design()['share_removals']), 1)
        self.assertFalse(shares.in_sync(self.conn, 'nas'))
        srv['on_ok']({'status': 'ok'})
        self.assertNotIn('share_removals', self.design())
        self.assertTrue(shares.in_sync(self.conn, 'nas'))                  # nothing left to deploy
        self.assertNotIn('nas', shares.designed_hosts(self.conn))

    def test_the_topology_keeps_them_and_cannot_overwrite_them(self):
        self.queue(NFS_OLD)
        merged = blueprint.merge_intent(blueprint.from_index(self.conn, 'nas'), self.design())
        self.assertEqual(merged['share_removals'], self.design()['share_removals'])


class RemoveTakenOver(Old):
    """Remove on a share taken over into the design (the owner's rpi01docker, 2026-12-15: "the share deletion still dosnt seem to stage
    and deploy right"): it used to leave the design only, then sat on the host as "on the host only" and needed a second Remove.
    One Remove now queues its removal from the host's own config too, so the next deploy takes it off the host."""

    def test_one_remove_takes_it_out_of_the_design_and_queues_it_off_the_host(self):
        shares.save_export(self.db, self.conn, 'nas', {'protocol': 'NFSv4.2', 'path': '/srv/old', 'rules': [{'clients': '*', 'options': 'ro'}]},
                           None, 'test', NFS_OLD, takeover=True)
        i = next(j for j, e in enumerate(self.design()['exports']) if e.get('path') == '/srv/old')
        res = shares.remove_export(self.db, self.conn, 'nas', i, None, 'gabe')
        self.assertEqual(res['queued'], [{'protocol': 'NFS', 'name': '/srv/old', 'path': '/srv/old'}])
        self.assertEqual(res['note'], '')
        [r] = self.design()['share_removals']
        self.assertEqual((r['path'], r['by']), ('/srv/old', 'gabe'))
        self.assertIn('nas', shares.designed_hosts(self.conn))           # the deploy has something to do though no share is designed
        self.assertIn('remove NFS /srv/old from /etc/exports', shares.script(self.conn, 'nas'))

    def test_one_that_cannot_go_says_why_and_stays_out_of_the_design(self):
        z = {'protocol': 'NFS', 'name': '/tank/z', 'path': '/tank/z'}
        shares.save_export(self.db, self.conn, 'nas', {'protocol': 'NFSv4.2', 'path': '/tank/z', 'rules': [{'clients': '*', 'options': 'rw'}]},
                           None, 'test', z, takeover=True)
        i = next(j for j, e in enumerate(self.design()['exports']) if e.get('path') == '/tank/z')
        res = shares.remove_export(self.db, self.conn, 'nas', i)
        self.assertEqual(res['queued'], [])
        self.assertIn('sharenfs', res['note'])
        self.assertNotIn('share_removals', self.design())

    def test_a_planned_share_queues_nothing(self):
        res = shares.save_export(self.db, self.conn, 'nas', {'protocol': 'NFSv4.2', 'path': '/srv/new', 'rules': [{'clients': '*', 'options': 'ro'}]},
                                 None, 'test')
        out = shares.remove_export(self.db, self.conn, 'nas', res['index'])
        self.assertEqual((out['queued'], out['note']), ([], ''))


class EarlierInstall(Old):
    """A share in the controller's own file that this controller's design does not hold: written by an earlier install (the owner's
    rpi01docker, 2026-12-15: "it is not in /etc/exports or /etc/exports.d" for both of its shares). Every shares deploy writes that
    file whole from the design, so removing it means queuing it, and the deploy writes the file again without it."""

    OWN = '# StorageForge NFS exports for nas. Written by shares-nas.sh; edit the design, not this file.\n"/srv/prev" 10.0.0.0/24(rw,sync)\n'
    OWN_SMB = '# StorageForge Samba shares for nas.\n[Prev]\n   path = /srv/prev\n'

    def setUp(self):
        super().setUp()
        inv = json.loads(json.dumps(INVENTORY))
        inv['nfs'] += '/srv/prev\t10.0.0.0/24(rw,sync,wdelay,root_squash)\n'
        inv['smb'] += '[Prev]\n\tpath = /srv/prev\n'
        inv['configs']['files']['/etc/exports.d/storageforge.exports'] = self.OWN
        inv['configs']['files']['/etc/samba/storageforge.conf'] = self.OWN_SMB
        self.inventory(inv)

    def test_it_can_be_removed_and_says_from_where(self):
        got = {(x['protocol'], x['name']): x for x in oldshares.listing(self.conn, 'nas')['shares']}
        nfs, smb = got[('NFS', '/srv/prev')], got[('SMB', 'Prev')]
        self.assertTrue(nfs['removable'], nfs['reason'])
        self.assertEqual(nfs['edits'], [])
        self.assertEqual(nfs['own_file'], '/etc/exports.d/storageforge.exports')
        self.assertTrue(smb['removable'], smb['reason'])
        self.assertEqual(smb['own_file'], '/etc/samba/storageforge.conf')
        self.assertNotIn('own_file', got[('NFS', '/srv/old')])           # one in the host's own /etc/exports is edited as before

    def test_queued_the_deploy_writes_the_file_again_without_it(self):
        before = shares.design_hash(self.conn, 'nas')
        self.queue({'protocol': 'NFS', 'name': '/srv/prev', 'path': '/srv/prev'}, {'protocol': 'SMB', 'name': 'Prev', 'path': '/srv/prev'})
        [nfs, smb] = self.design()['share_removals']
        self.assertEqual((nfs['edits'], smb['edits']), ([], []))
        self.assertNotEqual(shares.design_hash(self.conn, 'nas'), before)
        self.assertIn('nas', shares.designed_hosts(self.conn))
        listed = {x['name']: x for x in oldshares.listing(self.conn, 'nas')['shares']}
        self.assertTrue(listed['/srv/prev']['queued'])
        self.assertEqual(listed['/srv/prev']['own_file'], '/etc/exports.d/storageforge.exports')
        notes = [x['text'] for x in shares.check(self.conn, 'nas')['items'] if x['level'] == 'note']
        self.assertIn('deploying removes the old share NFS /srv/prev: the deploy writes the controller\'s own '
                      '/etc/exports.d/storageforge.exports again without it (after a backup)', notes)
        text = shares.script(self.conn, 'nas')
        self.assertIn('#   remove NFS /srv/prev: /etc/exports.d/storageforge.exports is written again without it', text)
        self.assertIn('#   remove SMB Prev: /etc/samba/storageforge.conf is written again without it', text)
        check = subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True)
        self.assertEqual(check.returncode, 0, check.stderr)

    def test_the_check_warns_a_deploy_would_take_it_away(self):
        self.queue(SMB_OLD)                                                          # a saved design, for something else
        warns = [x['text'] for x in shares.check(self.conn, 'nas')['items'] if x['level'] == 'warn']
        self.assertIn('NFS /srv/prev is in the controller\'s own /etc/exports.d/storageforge.exports but not in this design (an earlier '
                      'setup wrote it, or it was taken out of the design since): deploying nas\'s shares removes it. Edit it to take '
                      'it over and keep it, or Remove it', warns)
        self.assertTrue(any(w.startswith('SMB Prev is in the controller\'s own /etc/samba/storageforge.conf') for w in warns))
        self.queue({'protocol': 'NFS', 'name': '/srv/prev', 'path': '/srv/prev'})
        warns = [x['text'] for x in shares.check(self.conn, 'nas')['items'] if x['level'] == 'warn']
        self.assertFalse(any('/srv/prev' in w for w in warns))                       # removing it is what was asked

    def test_a_share_taken_over_and_renamed_is_the_designs(self):
        shares.save_export(self.db, self.conn, 'nas', {'protocol': 'NFSv4.2', 'path': '/srv/prev', 'rules': [{'clients': '*', 'options': 'ro'}]},
                           None, 'test', NFS_OLD, takeover=True)           # /srv/old taken over as /srv/prev, now in the own file
        got = {x['name']: x for x in oldshares.listing(self.conn, 'nas')['shares']}
        self.assertNotIn('/srv/prev', got)
        self.assertNotIn('/srv/old', got)
        warns = [x['text'] for x in shares.check(self.conn, 'nas')['items'] if x['level'] == 'warn']
        self.assertFalse(any(w.startswith('NFS /srv/prev is in the controller') for w in warns), warns)
        with self.assertRaises(ValueError):
            self.queue({'protocol': 'NFS', 'name': '/srv/prev', 'path': '/srv/prev'})

    def test_only_some_clients_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'controller\'s own file'):
            self.queue({'protocol': 'NFS', 'name': '/srv/prev', 'path': '/srv/prev', 'clients': ['10.0.0.0/24']})


class Routes(Old):
    def setUp(self):
        super().setUp()
        users.create(self.conn, 'root', PW, 'admin')
        users.create(self.conn, 'view', PW, 'viewer')
        self.web = server.create_app(server.App(self.db), 's' * 48)

    def client(self, who):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, who).status_code, 200)
        return c

    def test_list_queue_keep(self):
        c = self.client('root')
        r = c.get('/api/shares/old?host=nas')
        self.assertEqual(r.status_code, 200)
        self.assertIn('/srv/old', [x['name'] for x in r.json['shares']])
        self.assertEqual(c.get('/api/shares/old?host=nowhere').status_code, 404)
        self.assertEqual(c.post('/api/shares/old', json={'host': 'nas', 'shares': [{'protocol': 'NFS', 'path': '/tank/z'}]}).status_code, 400)
        r = c.post('/api/shares/old', json={'host': 'nas', 'shares': [NFS_OLD]})
        self.assertEqual(r.status_code, 200, r.json)
        self.assertEqual(r.json['queued'], [NFS_OLD])
        # a design saved from a page that never saw the removal does not drop it
        bp = {k: v for k, v in self.design().items() if k != 'share_removals'}
        self.assertEqual(c.put('/api/planner/design', json=bp).status_code, 200)
        self.assertEqual(len(self.design()['share_removals']), 1)
        self.assertEqual(c.delete('/api/shares/old?host=nas&protocol=NFS&path=/srv/old').status_code, 200)
        self.assertNotIn('share_removals', self.design())
        self.assertEqual(c.delete('/api/shares/old?host=nas&protocol=NFS&path=/srv/old').status_code, 404)
        actions = [a for (a,) in self.conn.all("SELECT action FROM audit_log WHERE action LIKE 'shares.remove_old%' ORDER BY 1")]
        self.assertEqual(actions, ['shares.remove_old', 'shares.remove_old.keep'])

    def test_a_viewer_may_look_but_not_remove(self):
        c = self.client('view')
        self.assertEqual(c.get('/api/shares/old?host=nas').status_code, 200)
        self.assertEqual(c.post('/api/shares/old', json={'host': 'nas', 'shares': [NFS_OLD]}).status_code, 403)
        self.assertEqual(c.delete('/api/shares/old?host=nas&protocol=NFS&path=/srv/old').status_code, 403)
        self.assertNotIn('share_removals', self.design() or {})


class Script(unittest.TestCase):
    """remove_old as the deploy runs it, against copies of the files."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.root = self.dir / 'root'
        (self.root / 'etc' / 'exports.d').mkdir(parents=True)
        (self.root / 'etc' / 'samba').mkdir()
        (self.root / 'etc' / 'exports').write_text(EXPORTS)
        (self.root / 'etc' / 'exports.d' / 'zfs.exports').write_text('/srv/old *(rw)\n')     # ZFS's: never counted, never edited
        (self.root / 'etc' / 'samba' / 'smb.conf').write_text(SMB)
        self.bin = self.dir / 'bin'
        self.bin.mkdir()
        for name, body in (('exportfs', 'echo "exportfs $*" >>"$STUB_DIR/log"; [[ $1 == -s && -f $STUB_DIR/etab ]] && cat "$STUB_DIR/etab"; exit 0'),
                           ('systemctl', 'echo "systemctl $*" >>"$STUB_DIR/log"; exit 0'),
                           ('testparm', '[[ -f $STUB_DIR/testparm ]] && cat "$STUB_DIR/testparm"; exit 0')):
            (self.bin / name).write_text(f'#!/bin/bash\n{body}\n')
            (self.bin / name).chmod(0o755)

    def bp(self, *removals):
        files = {'/etc/exports': EXPORTS, '/etc/samba/smb.conf': SMB}
        out = []
        for r in removals:
            p = oldshares._proto(r)
            text = files['/etc/samba/smb.conf' if p == 'SMB' else '/etc/exports']
            if p == 'SMB':
                old = [s['lines'] for s in oldshares.smb_sections(text) if s['name'] == r['name']]
                edits = [{'file': '/etc/samba/smb.conf', 'old': oldshares._enc(o), 'new': ''} for o in old]
            else:
                es = [e for e in oldshares.nfs_entries(text) if e['path'] == r['path']]
                edits = [{'file': '/etc/exports', 'old': oldshares._enc(e['lines']),
                          'new': oldshares._enc(oldshares._nfs_without(e, set(r['clients'])) if r.get('clients') else [])} for e in es]
            out.append({**r, 'edits': edits})
        return {'share_removals': out}

    def run_it(self, bp, apply='1', designed=''):
        decl, _ = oldshares.script_parts(bp)
        kit = ('set -f; STAMP=1; PROBLEMS=0\n'
               'ok() { echo "ok $*"; }; missing() { echo "missing $*"; }; conflict() { echo "conflict $*"; PROBLEMS=$((PROBLEMS + 1)); }\n'
               'doing() { echo "doing $*"; }; info() { echo "info $*"; }; section() { echo "== $*"; }; durable() { :; }; unit_of() { echo "$1"; }\n'
               "E_PROTO=() E_PATH=() E_NAME=()\n" + designed)
        helpers = re.search(r'^backup\(\) .*\n', shares.SHARES_BODY_3, re.M).group(0) \
            + re.search(r'^reexport\(\) \{.*?^\}\n', shares.SHARES_BODY_3, re.M | re.S).group(0)
        code = 'set -euo pipefail\n' + kit + decl + helpers + oldshares.BASH + 'remove_old\necho "problems $PROBLEMS"\n'
        r = subprocess.run(['bash', '-c', code], capture_output=True, text=True, timeout=30,
                           env={**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', 'STUB_DIR': str(self.dir),
                                'SF_CONF_ROOT': str(self.root), 'APPLY': apply})
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def exports(self):
        return (self.root / 'etc' / 'exports').read_text()

    def log(self):
        p = self.dir / 'log'
        return p.read_text() if p.exists() else ''

    def test_the_export_goes_and_nothing_else(self):
        out = self.run_it(self.bp(NFS_OLD))
        self.assertIn('problems 0', out)
        self.assertEqual(self.exports(), '# the old NAS shares\n"/srv/my share" *(ro)\n/srv/keep\thost(rw)\n')
        self.assertEqual((self.root / 'etc' / 'exports.storageforge-1').read_text(), EXPORTS)          # the backup, as it was
        self.assertEqual((self.root / 'etc' / 'exports.d' / 'zfs.exports').read_text(), '/srv/old *(rw)\n')
        self.assertEqual((self.root / 'etc' / 'samba' / 'smb.conf').read_text(), SMB)
        self.assertIn('exportfs -ra', self.log())
        self.assertIn('ok /srv/old is not exported any more', out)

    def test_a_report_changes_nothing(self):
        out = self.run_it(self.bp(NFS_OLD, SMB_OLD), apply='0')
        self.assertIn('missing would remove from /etc/exports:', out)
        self.assertIn('            [Old]', out)
        self.assertEqual(self.exports(), EXPORTS)
        self.assertEqual((self.root / 'etc' / 'samba' / 'smb.conf').read_text(), SMB)
        self.assertEqual(self.log(), '')
        self.assertFalse((self.root / 'etc' / 'exports.storageforge-1').exists())

    def test_matched_on_the_lines_not_their_place(self):
        (self.root / 'etc' / 'exports').write_text('/srv/new *(ro)\n\n' + EXPORTS)
        out = self.run_it(self.bp(NFS_OLD))
        self.assertIn('problems 0', out)
        self.assertNotIn('/srv/old', self.exports())
        self.assertIn('/srv/new *(ro)\n', self.exports())

    def test_a_file_that_changed_since_the_scan_is_refused(self):
        changed = EXPORTS.replace('10.0.0.9(ro)', '10.0.0.9(rw)')
        (self.root / 'etc' / 'exports').write_text(changed)
        out = self.run_it(self.bp(NFS_OLD))
        self.assertIn('conflict NFS /srv/old: the host\'s config changed since the scan', out)
        self.assertIn('problems 1', out)
        self.assertEqual(self.exports(), changed)
        self.assertFalse((self.root / 'etc' / 'exports.storageforge-1').exists())
        self.assertEqual(self.log(), '')

    def test_another_line_of_the_share_added_since_is_refused_too(self):
        (self.root / 'etc' / 'exports.d' / 'later.exports').write_text('/srv/old/ 10.0.0.7(rw)\n')
        out = self.run_it(self.bp(NFS_OLD))
        self.assertIn('problems 1', out)
        self.assertEqual(self.exports(), EXPORTS)

    def test_a_rerun_finds_it_gone_and_succeeds(self):
        bp = self.bp(NFS_OLD, SMB_OLD)
        self.run_it(bp)
        (self.dir / 'log').unlink()
        out = self.run_it(bp)
        self.assertIn('ok NFS /srv/old is not in the host\'s own config any more', out)
        self.assertIn('ok SMB [Old] is not in the host\'s own config any more', out)
        self.assertIn('problems 0', out)
        self.assertEqual(self.log(), '')                                    # nothing to reload

    def test_the_samba_section_goes_and_its_neighbours_stay(self):
        out = self.run_it(self.bp(SMB_OLD))
        self.assertIn('problems 0', out)
        self.assertEqual((self.root / 'etc' / 'samba' / 'smb.conf').read_text(),
                         '[global]\n   workgroup = W\n\n\n# the one we keep\n[keep]\n   path = /k\n')
        self.assertEqual((self.root / 'etc' / 'samba' / 'smb.conf.storageforge-1').read_text(), SMB)
        self.assertIn('systemctl reload smb', self.log())
        self.assertEqual(self.exports(), EXPORTS)

    def test_still_served_after_the_reload_is_a_problem(self):
        (self.dir / 'testparm').write_text('[global]\n[old]\n\tpath = /srv/old\n')
        (self.dir / 'etab').write_text('/srv/old\t10.0.0.9(ro)\n')
        out = self.run_it(self.bp(SMB_OLD, NFS_OLD))
        self.assertIn('conflict [Old] is still in Samba\'s config', out)
        self.assertIn('conflict /srv/old is still exported after exportfs -ra', out)
        out = self.run_it(self.bp(NFS_OLD), designed="E_PROTO=(NFS) E_PATH=(/srv/old) E_NAME=(/srv/old)\n")
        self.assertNotIn('still exported', out)                             # the design serves it again from its own file

    def test_some_clients_only(self):
        bp = self.bp({**NFS_OLD, 'clients': ['10.0.0.9']})
        out = self.run_it(bp)
        self.assertIn('problems 0', out)
        self.assertEqual(self.exports(), EXPORTS.replace('/srv/old 10.0.0.0/24(rw,sync) \\\n    10.0.0.9(ro)\n', '/srv/old 10.0.0.0/24(rw,sync)\n'))
        self.assertNotIn('not exported any more', out)                      # the export stays, for the others
        out = self.run_it(bp)
        self.assertIn('those clients are not in the host\'s exports any more', out)
        self.assertIn('problems 0', out)


    def test_in_the_hosts_exports_and_the_own_file_too_the_server_step_finishes_it(self):
        (self.root / 'etc' / 'exports.d' / 'storageforge.exports').write_text('"/srv/old" *(rw)\n')
        (self.dir / 'etab').write_text('/srv/old\t*(rw)\n')                 # still exported, from the own file
        out = self.run_it(self.bp(NFS_OLD))
        self.assertIn('problems 0', out)
        self.assertIn('ok /srv/old is in the controller\'s own file too: the server step below writes it again without it', out)
        self.assertNotIn('/srv/old', self.exports())

    def test_a_share_only_in_the_controllers_own_file_is_left_to_the_server_step(self):
        own = self.root / 'etc' / 'exports.d' / 'storageforge.exports'
        own.write_text('"/srv/prev" *(rw)\n')
        out = self.run_it({'share_removals': [{'protocol': 'NFS', 'name': '/srv/prev', 'path': '/srv/prev', 'edits': []}]})
        self.assertIn('problems 0', out)
        self.assertIn('ok NFS /srv/prev is in the controller\'s own file only: the server step below writes it again without it', out)
        self.assertEqual(own.read_text(), '"/srv/prev" *(rw)\n')        # server_nfs writes it, not remove_old
        self.assertEqual(self.exports(), EXPORTS)


if __name__ == '__main__':
    unittest.main()
