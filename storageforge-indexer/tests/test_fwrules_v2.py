"""storageforge-fwrules v2, the safety floor under a lockdown (docs/superpowers/specs/2026-12-12-ring-relay-lockdown-design.md, Phase 0):
named rollback units with a journal each, pending markers that boot undoes before it loads anything, the lock-* verbs and `version`,
and the sfnet forward chain that drops whatever would cross between sf0 and SF Edge's sfe-* interfaces.

Text checks first, then the program in bash against the real nft of a network namespace of this user's own (a fresh namespace and
`boot` stand for a reboot, as in test_wave_net), packets injected across the forward chain, and the same again in a container that
Docker really restarts.
"""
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
import time
import unittest
import uuid
from pathlib import Path

from storageforge_index import accessrules as ar, changes, firewall, inframeasure, steps_infra   # noqa: F401  (changes first: steps_infra needs it)

try:
    from test_wave_net import NS_OK, Namespace
    from test_accessrules import LISTS, NET
except ImportError:      # run as tests.test_x from the project folder
    from tests.test_wave_net import NS_OK, Namespace
    from tests.test_accessrules import LISTS, NET

NETRULES = '/usr/local/sbin/storageforge-netrules'
LOCK_TABLE = """table inet storageforge_lockdown {
  chain input {
    type filter hook input priority -145; policy accept;
    iifname "lo" accept
    ct state established,related accept
    tcp dport { 8006 } counter drop comment "mgmt-lockdown"
  }
}
"""
# systemd-run starts a timer and systemctl stop ends it, kept in $LOG.timers, where list-timers finds it
STUBS = {
    'systemd-run': 'echo "systemd-run $*" >>"$LOG"\nfor a; do case $a in --unit=*) echo "${a#--unit=}.timer" >>"$LOG.timers" ;; esac; done',
    'systemctl': ('echo "systemctl $*" >>"$LOG"\ncase $1 in\n  list-timers) cat "$LOG.timers" 2>/dev/null ;;\n'
                  '  stop) grep -vxF -- "$2" "$LOG.timers" >"$LOG.t" 2>/dev/null; mv -f "$LOG.t" "$LOG.timers" ;;\nesac\nexit 0'),
    'logger': 'echo "logger $*" >>"$LOG"',
}
# Ethernet frames written straight onto one end of a veth, so they arrive on the other end from an address that is not this
# host's, and are routed on: what a peer behind sf0 (or behind sfe-*) sending through this member looks like to the kernel.
INJECT = r"""
import os, socket, struct, sys
def csum(b):
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff
out, dmac, smac, src, dst, n = sys.argv[1:7]
udp = struct.pack('!HHHH', 40000, 9, 12, 0) + b'ping'
ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((out, 0))
for _ in range(int(n)):
    s.send(bytes.fromhex(dmac.replace(':', '')) + bytes.fromhex(smac.replace(':', '')) + b'\x08\x00' + ip + udp)
"""
# echo requests the same way, to the member's own address on sf0
PING = r"""
import os, socket, struct, sys
def csum(b):
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff
out, dmac, smac, src, dst, n = sys.argv[1:7]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((out, 0))
for seq in range(int(n)):
    icmp = struct.pack('!BBHHH', 8, 0, 0, 1000 + seq, 1) + b'probe!'      # a new id each: conntrack sees a new flow, as a probe is
    icmp = icmp[:2] + struct.pack('!H', csum(icmp)) + icmp[4:]
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(icmp), seq + 1, 0, 64, 1, 0, socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
    s.send(bytes.fromhex(dmac.replace(':', '')) + bytes.fromhex(smac.replace(':', '')) + b'\x08\x00' + ip + icmp)
"""
# counts the echo requests of each source that got past the sfnet table (priority -140) on their way in
ECHO_PROBE = """table inet probe {
  chain input {
    type filter hook input priority 0; policy accept;
    ip saddr 10.203.0.9 icmp type echo-request counter comment "probe-noisy"
    ip saddr 10.203.0.10 icmp type echo-request counter comment "probe-quiet"
  }
}
"""
# sf0 and sfe-0000abcd are the member's ends of two veths; lan0 is a third way out, which the chain must leave alone
WIRE = """set -e
ip link add sf0 type veth peer name peer-sf
ip link add sfe-0000abcd type veth peer name peer-sfe
ip link add lan0 type dummy
ip addr add 10.203.0.2/20 dev sf0
ip addr add 10.77.0.1/24 dev sfe-0000abcd
for i in sf0 peer-sf sfe-0000abcd peer-sfe lan0; do ip link set "$i" up; done
ip route add 192.168.50.0/24 dev lan0
mac() { ip -o link show "$1" | grep -o 'link/ether [0-9a-f:]*' | cut -d' ' -f2; }
"""
SEND = """python3 -c "$INJECT" peer-sf "$(mac sf0)" "$(mac peer-sf)" 10.203.0.9 10.77.0.2 5
python3 -c "$INJECT" peer-sfe "$(mac sfe-0000abcd)" "$(mac peer-sfe)" 10.77.0.9 10.203.0.9 3
python3 -c "$INJECT" peer-sf "$(mac sf0)" "$(mac peer-sf)" 10.203.0.9 192.168.50.7 2
"""
# counts what got past the sfnet table (priority -140) on its way out, at priority 0
PROBE = """table inet probe {
  chain forward {
    type filter hook forward priority 0; policy accept;
    oifname "sfe-*" counter comment "probe-to-edge"
    oifname "sf0" counter comment "probe-to-sf"
    oifname "lan0" counter comment "probe-to-lan"
  }
}
"""


def fwrules_text(bin_dir) -> str:
    """The program as the host gets it, with the stand-ins first on the PATH it sets itself, and no netrules program to call."""
    text = steps_infra.FWRULES.replace(NETRULES, '/nonexistent/storageforge-netrules').replace('export LC_ALL=C PATH=', f'export LC_ALL=C PATH={bin_dir}:', 1)
    assert text != steps_infra.FWRULES
    return text


def counters(nft_json: str) -> dict:
    """{comment: packets} of the rules in `nft -j list ruleset`, as a reading reads them."""
    model = firewall.parse_nft(nft_json)
    out = {}
    for r in model['rules']:
        if r.get('comment'):
            out[r['comment']] = out.get(r['comment'], 0) + int(r.get('packets') or 0)
    return out


class Text(unittest.TestCase):
    """The program as text: what a host runs and what a reading reads back."""

    def test_the_version_is_one_number_in_both_places(self):
        self.assertEqual(steps_infra.FWRULES_VERSION, 7)
        self.assertIn(f'\nFWRULES_VERSION={steps_infra.FWRULES_VERSION}\n', steps_infra.FWRULES)
        self.assertIn('  version) echo "$FWRULES_VERSION" ;;', steps_infra.FWRULES)

    def test_every_verb_is_in_the_usage(self):
        usage = re.search(r'usage: storageforge-fwrules ([a-z|-]+)', steps_infra.FWRULES)[1].split('|')
        cases = re.findall(r'^  ([a-z-]+)\)', steps_infra.FWRULES, re.M)
        self.assertEqual(sorted(usage), sorted(cases))
        for verb in ('version', 'lock-check', 'lock-set', 'lock-back', 'lock-off', 'confirm-check', 'pending', 'state', 'boot-late'):
            self.assertIn(verb, usage)

    def test_boot_undoes_what_is_pending_before_it_loads_anything(self):
        boot = re.search(r'^  boot\).*?;;$', steps_infra.FWRULES, re.M | re.S)[0]
        order = [boot.index(x) for x in ('undo_pending early', 'for f in "$DIR"/rules/*', 'load_fences', 'storageforge-netrules load',
                                         'sfnet_load "$DIR/sfnet.nft"', 'tbl_load "$LOCK" "$DIR/lockdown.nft"')]
        self.assertEqual(order, sorted(order))

    def test_each_unit_has_its_own_journal_and_the_old_one_keeps_its_name(self):
        self.assertIn('UNITS=(sf-fw-rollback sf-lock-rollback)', steps_infra.FWRULES)
        self.assertIn('if [[ $1 == sf-lock-rollback ]]; then echo "$DIR/lock.journal"; else echo "$DIR/journal"; fi', steps_infra.FWRULES)
        # what a timer armed by a v1 program runs when it fires is still the old unit's revert
        self.assertIn('local u=${1:-sf-fw-rollback}', steps_infra.FWRULES)
        self.assertIn('/usr/local/sbin/storageforge-fwrules confirm\n', steps_infra.CONFIRM_SCRIPT)

    def test_the_late_unit_waits_for_the_network_managers(self):
        late = steps_infra.FWRULES_LATE_UNIT
        self.assertIn('ExecStart=/usr/local/sbin/storageforge-fwrules boot-late', late)
        for unit in ('storageforge-fwrules.service', 'network-online.target', 'NetworkManager.service', 'systemd-networkd.service', 'networking.service'):
            self.assertRegex(late, rf'(?m)^After=.*\b{re.escape(unit)}')
        self.assertIn('Wants=network-online.target', late)
        self.assertIn(f"cat >/etc/systemd/system/storageforge-fwrules-late.service <<'SF_FWLATE'\n{late}SF_FWLATE\n", steps_infra.BASH)
        self.assertIn('systemctl enable -q storageforge-fwrules.service storageforge-fwrules-late.service', steps_infra.BASH)

    def test_fw_arm_names_a_unit_only_when_asked(self):
        arm = re.search(r'^fw_arm\(\) \{.*?\}$', steps_infra.BASH, re.M)[0]
        self.assertIn('"$FW" note ${3:+"$3"} "$2"', arm)
        self.assertIn('"$FW" arm "$1" ${3:+"$3"}', arm)

    def test_the_reading_reports_the_version(self):
        self.assertIn('fwrules', inframeasure.SECTIONS)
        self.assertIn('try "$fw" version', inframeasure.BODY)
        self.assertIn('try "$fw" state', inframeasure.BODY)
        none = {'failed': {}, 'local_off': None}
        self.assertEqual(inframeasure.parse_fwrules(['v\t2', 'p\tsf-lock-rollback\t1765540800']), {'version': 2, 'pending': {'sf-lock-rollback': 1765540800}, **none})
        self.assertEqual(inframeasure.parse_fwrules(['v\t']), {'version': 1, 'pending': {}, **none})          # a v1 program: no version verb
        self.assertIsNone(inframeasure.parse_fwrules([]))
        self.assertEqual(inframeasure.parse_fwrules(['v\t2', 'p\tx; rm\t1', 'p\tsf-fw-rollback\tsoon', 'f\tsf-x\t2', 'o\tyesterday']), {'version': 2, 'pending': {}, **none})
        self.assertEqual(inframeasure.parse_fwrules(['v\t2', 'f\tsf-fw-rollback\t2', 'o\t1765540800']),
                         {'version': 2, 'pending': {}, 'failed': {'sf-fw-rollback': 2}, 'local_off': 1765540800})
        out = '\n'.join(f'@@{s}' + ('\nv\t2' if s == 'fwrules' else '') for s in inframeasure.SECTIONS)
        reading = inframeasure.parse(out)
        self.assertEqual(inframeasure.fwrules_version(reading), 2)
        self.assertIsNone(inframeasure.fwrules_version(inframeasure.parse('\n'.join(f'@@{s}' for s in inframeasure.SECTIONS))))


class _Host(unittest.TestCase):
    """storageforge-fwrules in a network namespace with the real nft, stand-ins for systemd-run, systemctl and logger."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.bin = self.d / 'bin'
        self.bin.mkdir()
        for name, body in STUBS.items():
            (self.bin / name).write_text(f'#!/bin/bash\n{body}\n')
            (self.bin / name).chmod(0o755)
        self.dir = self.d / 'fw'
        self.prog = self.d / 'storageforge-fwrules'
        self.prog.write_text(fwrules_text(self.bin))
        self.prog.chmod(0o755)
        self.env = {**os.environ, 'LOG': str(self.d / 'log'), 'SF_FW_DIR': str(self.dir), 'SF_FW_UNDO': str(self.d / 'undo'), 'FW': str(self.prog), 'INJECT': INJECT}
        self.ns = Namespace()
        self.addCleanup(lambda: self.ns.close())
        (self.d / 'sfnet.nft').write_text(ar.sfnet_ruleset(NET, 'nas', [], LISTS))
        (self.d / 'lock.nft').write_text(LOCK_TABLE)

    def fw(self, *words, ok=True):
        r = self.ns.run(f'"$FW" {" ".join(words)}', self.env)
        if ok:
            self.assertEqual(r.returncode, 0, f'{words}: {r.stdout}{r.stderr}')
        return r

    def tables(self) -> set:
        out = self.ns.run('nft list tables', self.env).stdout
        return {line.split()[-1] for line in out.splitlines() if line.startswith('table ')}

    def reboot(self):
        """A fresh namespace has an empty firewall, as a host has after a reboot, and no transient timer is left: then the boot unit
        runs storageforge-fwrules boot."""
        (self.d / 'log.timers').unlink(missing_ok=True)
        self.ns.close()
        self.ns = Namespace()
        return self.fw('boot')

    def log(self) -> str:
        p = self.d / 'log'
        return p.read_text() if p.exists() else ''

    def set_sfnet(self, stamp='s1', roll='10'):
        self.fw('arm', roll)
        self.fw('note', f'"$FW sfnet-back {stamp}"')
        self.fw('sfnet-set', str(self.d / 'sfnet.nft'), stamp)

    def set_lock(self, stamp='l1', roll='10'):
        self.fw('arm', roll, 'sf-lock-rollback')
        self.fw('note', 'sf-lock-rollback', f'"$FW lock-back {stamp}"')
        self.fw('lock-check', str(self.d / 'lock.nft'))
        self.fw('lock-set', str(self.d / 'lock.nft'), stamp)


@unittest.skipUnless(NS_OK, 'needs nft, unshare and nsenter, and a user namespace')
class Units(_Host):

    def test_an_unconfirmed_change_does_not_survive_a_reboot(self):
        before = int(time.time())
        self.set_sfnet(roll='10')
        self.assertIn('storageforge_sfnet', self.tables())
        deadline = int((self.dir / 'pending.sf-fw-rollback').read_text())
        self.assertTrue(before + 600 <= deadline <= int(time.time()) + 600)
        self.assertIn('systemd-run --quiet --unit=sf-fw-rollback --on-active=10min --timer-property=AccuracySec=5s', self.log())
        self.assertIn(f'{self.prog} revert sf-fw-rollback', self.log())
        r = self.reboot()
        self.assertIn('FW-ROLLBACK reverted', r.stdout)
        self.assertNotIn('storageforge_sfnet', self.tables())
        self.assertFalse((self.dir / 'sfnet.nft').exists(), 'the file boot loads was put back as it was before: no file')
        self.assertFalse((self.dir / 'pending.sf-fw-rollback').exists())
        self.assertFalse((self.dir / 'journal').exists())
        self.assertIn('logger -t storageforge-fwrules sf-fw-rollback was not confirmed before the reboot: undone', self.log())
        # and the next reboot has nothing left to undo
        self.assertNotIn('FW-ROLLBACK', self.reboot().stdout)

    def test_a_confirmed_change_is_kept_across_a_reboot(self):
        self.set_sfnet()
        self.assertIn('FW-ROLLBACK confirmed', self.fw('confirm').stdout)
        self.assertIn('systemctl stop sf-fw-rollback.timer', self.log())
        self.assertFalse((self.dir / 'pending.sf-fw-rollback').exists())
        self.reboot()
        self.assertIn('storageforge_sfnet', self.tables())
        self.assertEqual((self.dir / 'sfnet.nft').read_text(), (self.d / 'sfnet.nft').read_text())

    def test_a_lockdown_and_an_sfnet_change_in_one_window_revert_apart(self):
        self.set_sfnet()
        self.set_lock()
        self.assertEqual({'storageforge_sfnet', 'storageforge_lockdown'} - self.tables(), set())
        self.assertIn('sfnet-back s1', (self.dir / 'journal').read_text())
        self.assertNotIn('lock-back', (self.dir / 'journal').read_text())
        self.assertIn('lock-back l1', (self.dir / 'lock.journal').read_text())
        self.assertNotIn('sfnet-back', (self.dir / 'lock.journal').read_text())
        self.assertIn('--unit=sf-lock-rollback --on-active=10min', self.log())
        self.assertIn(f'{self.prog} revert sf-lock-rollback', self.log())
        self.assertEqual(self.fw('pending').stdout.split()[::2], ['sf-fw-rollback', 'sf-lock-rollback'])
        # the sfnet timer fires: the lockdown stays, with its own timer still running
        self.fw('revert', 'sf-fw-rollback')
        self.assertNotIn('storageforge_sfnet', self.tables())
        self.assertIn('storageforge_lockdown', self.tables())
        self.assertTrue((self.dir / 'pending.sf-lock-rollback').exists())
        self.assertTrue((self.dir / 'lock.journal').exists())
        # the lockdown is confirmed; the sfnet rules set again and left unconfirmed: a reboot undoes only them
        seen = len(self.log())
        self.fw('confirm', 'sf-lock-rollback')
        self.assertIn('systemctl stop sf-lock-rollback.timer', self.log()[seen:])
        self.assertNotIn('systemctl stop sf-fw-rollback.timer', self.log()[seen:])
        self.set_sfnet(stamp='s2')
        self.reboot()
        self.assertEqual(self.tables() & {'storageforge_sfnet', 'storageforge_lockdown'}, {'storageforge_lockdown'})
        # the other way round: the sfnet rules confirmed, and a change of the lockdown (8006 to 8007) not
        self.set_sfnet(stamp='s3')
        self.fw('confirm')
        (self.d / 'lock.nft').write_text(LOCK_TABLE.replace('8006', '8007'))
        self.set_lock(stamp='l2', roll='5')
        self.assertIn('dport 8007', self.ns.run('nft list table inet storageforge_lockdown', self.env).stdout)
        self.reboot()
        self.assertEqual(self.tables() & {'storageforge_sfnet', 'storageforge_lockdown'}, {'storageforge_sfnet', 'storageforge_lockdown'})
        lock = self.ns.run('nft list table inet storageforge_lockdown', self.env).stdout
        self.assertIn('dport 8006', lock)
        self.assertNotIn('8007', lock)
        self.assertNotIn('8007', (self.dir / 'lockdown.nft').read_text())

    def test_calls_of_a_v1_plan_still_mean_the_old_unit(self):
        self.fw('note', f'"touch {self.d}/undone"')                # one word: a line of shell, never a unit name
        self.fw('arm', '5')
        self.assertTrue((self.dir / 'journal').exists())
        self.assertTrue((self.dir / 'pending.sf-fw-rollback').exists())
        self.assertIn('FW-ROLLBACK reverted', self.fw('revert').stdout)
        self.assertTrue((self.d / 'undone').exists())
        self.assertFalse((self.dir / 'pending.sf-fw-rollback').exists())
        # an unknown unit is refused and arms nothing
        r = self.fw('arm', '5', 'sf-other-rollback', ok=False)
        self.assertEqual(r.returncode, 2)
        self.assertIn('no such rollback unit', r.stderr)
        self.assertEqual(sorted(p.name for p in self.dir.glob('pending.*')), [])
        self.assertEqual(self.fw('arm', '0', ok=False).returncode, 2)

    def test_a_second_arm_in_the_same_window_keeps_the_first_deadline(self):
        self.fw('arm', '10')
        first = (self.dir / 'pending.sf-fw-rollback').read_text()
        self.fw('arm', '60')
        self.assertEqual((self.dir / 'pending.sf-fw-rollback').read_text(), first)
        self.assertEqual(self.log().count('systemd-run'), 1, 'the timer already there is the one that counts')

    def test_a_marker_with_no_timer_behind_it_or_past_its_deadline_is_written_again(self):
        marker = self.dir / 'pending.sf-fw-rollback'
        self.dir.mkdir()
        marker.write_text('1000\n')                    # an arm whose systemd-run failed, long ago: no timer is listed
        before = int(time.time())
        self.fw('arm', '10')
        self.assertGreaterEqual(int(marker.read_text()), before + 600)
        self.assertEqual(self.log().count('systemd-run'), 1)
        marker.write_text('1000\n')                    # a timer still listed, with a deadline already past
        self.fw('arm', '10')
        self.assertGreaterEqual(int(marker.read_text()), before + 600)
        self.assertEqual(self.log().count('systemd-run'), 1)
        self.assertEqual(self.fw('state').stdout, f'p\tsf-fw-rollback\t{marker.read_text().strip()}\n')

    def test_confirm_says_so_when_nothing_is_left_to_confirm(self):
        r = self.fw('confirm', ok=False)
        self.assertEqual((r.returncode, r.stdout), (1, 'FW-ROLLBACK nothing-pending\n'))
        # the timer fired (or a reboot undid it) before the controller got through: the plan is not marked as deployed
        self.set_sfnet()
        self.fw('revert')
        r = self.fw('confirm', ok=False)
        self.assertNotIn('FW-ROLLBACK confirmed', r.stdout)
        self.assertEqual(r.returncode, 1)
        self.set_sfnet(stamp='s2')
        self.reboot()
        self.assertNotIn('FW-ROLLBACK confirmed', self.fw('confirm', ok=False).stdout)
        # a timer a v1 program armed has no marker, and is still confirmed
        (self.d / 'log.timers').write_text('sf-fw-rollback.timer\n')
        self.assertIn('FW-ROLLBACK confirmed', self.fw('confirm').stdout)
        # and confirming takes away the copies a network step kept to put back
        undo = self.d / 'undo'
        undo.mkdir()
        (undo / 'sf-undo-10-sf-addr.conf-20261212-120000').write_text('[Address]\n')
        self.fw('arm', '10')
        self.fw('confirm')
        self.assertEqual(list(undo.iterdir()), [])

    def test_a_line_that_fails_is_kept_and_reported(self):
        # as a network step's line reads after a reboot emptied /run: the copy is gone, and the command after it works
        self.fw('arm', '10')
        self.fw('note', f'"touch {self.d}/first"')
        self.fw('note', f'"mv -f {self.d}/gone {self.d}/put-back; touch {self.d}/after"')
        r = self.fw('revert', ok=False)
        self.assertEqual(r.returncode, 1)
        self.assertIn('FW-ROLLBACK incomplete 1', r.stdout)
        self.assertNotIn('FW-ROLLBACK reverted', r.stdout)
        self.assertTrue((self.d / 'first').exists() and (self.d / 'after').exists(), 'every line still runs')
        self.assertEqual((self.dir / 'journal.failed').read_text(), f'mv -f {self.d}/gone {self.d}/put-back; touch {self.d}/after\n')
        self.assertIn('logger -t storageforge-fwrules sf-fw-rollback: 1 line(s) could not be undone', self.log())
        self.assertFalse((self.dir / 'journal').exists())
        self.assertEqual(self.fw('state').stdout, 'f\tsf-fw-rollback\t1\n')

    def test_a_network_steps_line_waits_for_the_network(self):
        self.set_sfnet()
        self.fw('note', f'"touch {self.d}/network-undone"')
        self.reboot()
        # boot leaves the whole journal to boot-late, which the second unit runs once the network managers are up
        self.assertFalse((self.d / 'network-undone').exists())
        self.assertTrue((self.dir / 'pending.sf-fw-rollback').exists())
        self.assertIn('sf-fw-rollback was not confirmed before the reboot: undone once the network is up', self.log())
        self.assertIn('storageforge_sfnet', self.tables())
        r = self.fw('boot-late')
        self.assertTrue((self.d / 'network-undone').exists())
        self.assertNotIn('storageforge_sfnet', self.tables())
        self.assertFalse((self.dir / 'pending.sf-fw-rollback').exists())
        self.assertIn('FW-ROLLBACK reverted', r.stdout)
        self.assertIn('sf-fw-rollback was not confirmed before the reboot: undone', self.log())
        self.assertEqual(self.fw('boot-late').stdout, '')

    def test_lock_off_at_the_console(self):
        self.set_lock()
        r = self.fw('lock-off')
        self.assertIn('LOCKDOWN off', r.stdout)
        self.assertNotIn('storageforge_lockdown', self.tables())
        self.assertFalse((self.dir / 'lockdown.nft').exists())
        self.assertEqual(len(list(self.dir.glob('lockdown.nft.off-*'))), 1, 'what was loaded is kept aside')
        self.assertTrue((self.dir / 'lockdown.local-off').read_text().strip().isdigit())
        self.assertFalse((self.dir / 'pending.sf-lock-rollback').exists())
        self.assertIn('logger -t storageforge-fwrules lockdown taken off at the console', self.log())
        at = (self.dir / 'lockdown.local-off').read_text().strip()
        self.assertEqual(self.fw('state').stdout, f'o\t{at}\n', 'the reading reports it, so the controller learns of it')
        self.reboot()
        self.assertNotIn('storageforge_lockdown', self.tables())

    def test_lock_check_refuses_a_broken_table(self):
        (self.d / 'bad.nft').write_text(LOCK_TABLE.replace('counter drop', 'counter dorp'))
        self.assertNotEqual(self.fw('lock-check', str(self.d / 'bad.nft'), ok=False).returncode, 0)
        self.assertNotEqual(self.fw('lock-set', str(self.d / 'bad.nft'), 'x', ok=False).returncode, 0)
        self.assertNotIn('storageforge_lockdown', self.tables())
        self.assertFalse((self.dir / 'lockdown.nft').exists())

    def test_confirm_check_says_what_the_controller_needs(self):
        out = self.fw('confirm-check', 'sf-lock-rollback').stdout
        self.assertIn(f'FWRULES-VERSION {steps_infra.FWRULES_VERSION}\nUNIT sf-lock-rollback idle\nTABLE storageforge_lockdown absent', out)
        self.set_lock()
        out = self.fw('confirm-check', 'sf-lock-rollback').stdout
        self.assertRegex(out, r'UNIT sf-lock-rollback pending \d{10}\nTABLE storageforge_lockdown loaded\n')
        self.assertIn('counter packets 0 bytes 0 drop comment "mgmt-lockdown"', out)
        self.assertIn('TABLE storageforge_sfnet absent', self.fw('confirm-check').stdout)
        self.assertEqual(self.fw('version').stdout, f'{steps_infra.FWRULES_VERSION}\n')

    def test_the_reading_reads_the_version_of_a_v2_a_v1_and_no_program(self):
        section = re.search(r'^sec fwrules\n.*?^fi\n', inframeasure.BODY, re.M | re.S)[0]
        prelude = 'sec() { printf "\\n@@%s\\n" "$1"; }\ntry() { timeout 30 "$@" 2>/dev/null || :; }\n'

        def read(prog):
            r = self.ns.run(prelude + section.replace('/usr/local/sbin/storageforge-fwrules', str(prog)), self.env)
            return inframeasure.parse_fwrules(r.stdout.split('@@fwrules\n', 1)[1].splitlines())

        self.fw('arm', '10', 'sf-lock-rollback')
        got = read(self.prog)
        self.assertEqual(got['version'], steps_infra.FWRULES_VERSION)
        self.assertEqual(list(got['pending']), ['sf-lock-rollback'])
        v1 = self.d / 'v1'
        v1.write_text('#!/usr/bin/env bash\ncase ${1:-} in confirm) echo FW-ROLLBACK confirmed ;; *) echo "usage: storageforge-fwrules backend|has" >&2; exit 2 ;; esac\n')
        v1.chmod(0o755)
        self.assertEqual(read(v1), {'version': 1, 'pending': {}, 'failed': {}, 'local_off': None})
        self.assertIsNone(read(self.d / 'none'))


@unittest.skipUnless(NS_OK and shutil.which('python3'), 'needs nft, unshare, nsenter and python3, and a user namespace')
class ForwardDrop(_Host):
    """The table storageforge-fwrules loads for a member, and frames that would cross between sf0 and sfe-*: counted and dropped."""

    def test_nothing_crosses_between_the_network_and_edge(self):
        self.fw('sfnet-set', str(self.d / 'sfnet.nft'), 's1')
        (self.d / 'probe.nft').write_text(PROBE)
        r = self.ns.run(WIRE + 'sysctl -qw net.ipv4.ip_forward=1\nnft -f "$D/probe.nft"\n' + SEND + 'sleep 0.2\nnft -j list ruleset\n',
                        {**self.env, 'D': str(self.d)})
        self.assertEqual(r.returncode, 0, r.stderr)
        got = counters(r.stdout[r.stdout.index('{"nftables"'):])
        self.assertEqual((got['sfnet-fwd-to-edge'], got['sfnet-fwd-from-edge']), (5, 3))
        # dropped there: none of them got as far as the probe; what goes elsewhere is forwarded as before
        self.assertEqual((got['probe-to-edge'], got['probe-to-sf'], got['probe-to-lan']), (0, 0, 2))


@unittest.skipUnless(NS_OK and shutil.which('python3'), 'needs nft, unshare, nsenter and python3, and a user namespace')
class Echo(_Host):
    """The echo self rule has a bucket per source: one member pinging hard does not use up the probes of the others."""

    def test_a_noisy_member_does_not_starve_another_ones_probes(self):
        self.fw('sfnet-set', str(self.d / 'sfnet.nft'), 's1')
        (self.d / 'probe.nft').write_text(ECHO_PROBE)
        r = self.ns.run(WIRE + 'nft -f "$D/probe.nft"\n'
                        'python3 -c "$PING" peer-sf "$(mac sf0)" "$(mac peer-sf)" 10.203.0.9 10.203.0.2 40\n'
                        'python3 -c "$PING" peer-sf "$(mac sf0)" "$(mac peer-sf)" 10.203.0.10 10.203.0.2 3\n'
                        'sleep 0.2\nnft -j list ruleset\n', {**self.env, 'D': str(self.d), 'PING': PING})
        self.assertEqual(r.returncode, 0, r.stderr)
        got = counters(r.stdout[r.stdout.index('{"nftables"'):])
        self.assertEqual(got['probe-quiet'], 3, 'every probe of the quiet member is let in')
        self.assertLess(got['probe-noisy'], 40, 'the noisy one is held to its own rate')
        self.assertEqual(got['sfnet-self-echo'], got['probe-noisy'] + 3)


IMAGE = 'ring-p0-fwrules:test'
DOCKERFILE = """FROM alpine:3
RUN apk add --no-cache bash nftables iproute2 python3 coreutils
COPY storageforge-fwrules /usr/local/sbin/storageforge-fwrules
COPY systemd-run systemctl logger /usr/local/bin/
COPY boot.sh /boot.sh
RUN chmod 0755 /usr/local/sbin/storageforge-fwrules /usr/local/bin/systemd-run /usr/local/bin/systemctl /usr/local/bin/logger /boot.sh
ENTRYPOINT ["/boot.sh"]
"""
# what the boot unit does on a host, then stay up: a restart of the container is a reboot of its network namespace
BOOT = '#!/bin/bash\n/usr/local/sbin/storageforge-fwrules boot >>/var/log/fwboot.log 2>&1\necho booted >>/var/log/fwboot.log\nexec sleep infinity\n'


def _docker_ok() -> bool:
    return bool(shutil.which('docker')) and subprocess.run(['docker', 'info'], capture_output=True, timeout=30).returncode == 0


class InDocker(unittest.TestCase):
    """The program in a container Docker really restarts: arm, set, restart without a confirm and boot undoes it; confirm, and it
    stays; two units in one window apart; and the forward drop counted on injected frames."""

    built = False

    @classmethod
    def setUpClass(cls):
        if not _docker_ok():
            raise unittest.SkipTest('needs a Docker daemon this user may use')
        d = Path(tempfile.mkdtemp())
        try:
            (d / 'Dockerfile').write_text(DOCKERFILE)
            (d / 'storageforge-fwrules').write_text(steps_infra.FWRULES)
            for name, body in STUBS.items():
                (d / name).write_text(f'#!/bin/bash\n{body.replace(chr(36) + "LOG", "/var/log/stubs.log")}\n')
            (d / 'boot.sh').write_text(BOOT)
            b = subprocess.run(['docker', 'build', '-q', '-t', IMAGE, str(d)], capture_output=True, text=True, timeout=600)
        finally:
            shutil.rmtree(d)
        if b.returncode:
            raise unittest.SkipTest(f'could not build the test image from alpine:3 (no registry or package mirror?): {b.stderr.strip()[-300:]}')
        cls.built = True

    @classmethod
    def tearDownClass(cls):
        if cls.built:
            subprocess.run(['docker', 'rmi', '-f', IMAGE], capture_output=True, timeout=120)

    def setUp(self):
        self.name = f'ring-p0-fwrules-{uuid.uuid4().hex[:10]}'
        r = subprocess.run(['docker', 'run', '-d', '--name', self.name, '--cap-add', 'NET_ADMIN', '--cap-add', 'NET_RAW',
                            '--sysctl', 'net.ipv4.ip_forward=1', '--network', 'none', IMAGE], capture_output=True, text=True, timeout=120)
        if r.returncode:
            self.skipTest(f'could not start a container with NET_ADMIN here: {r.stderr.strip()[-300:]}')
        self.addCleanup(subprocess.run, ['docker', 'rm', '-f', self.name], capture_output=True, timeout=120)
        self.wait_booted(1)
        if self.sh('nft list ruleset', ok=False).returncode:
            self.skipTest('nft cannot read the ruleset in the container: no NET_ADMIN')
        self.put('/tmp/sfnet.nft', ar.sfnet_ruleset(NET, 'nas', [], LISTS))
        self.put('/tmp/lock.nft', LOCK_TABLE)

    def sh(self, script, ok=True, stdin=None, env=None):
        argv = ['docker', 'exec', '-i']
        for k, v in (env or {}).items():
            argv += ['-e', f'{k}={v}']
        r = subprocess.run(argv + [self.name, 'bash', '-c', 'FW=/usr/local/sbin/storageforge-fwrules\n' + script], input=stdin, capture_output=True, text=True, timeout=120)
        if ok:
            self.assertEqual(r.returncode, 0, f'{script}\n{r.stdout}{r.stderr}')
        return r

    def put(self, path, text):
        self.sh(f'cat >{path}', stdin=text)

    def wait_booted(self, n):
        for _ in range(200):
            r = subprocess.run(['docker', 'exec', self.name, 'sh', '-c', 'grep -c booted /var/log/fwboot.log'], capture_output=True, text=True)
            if r.stdout.strip() == str(n):
                return
            time.sleep(0.05)
        self.fail(f'the container did not run boot {n} times')

    def restart(self, n):
        subprocess.run(['docker', 'restart', '-t', '1', self.name], capture_output=True, check=True, timeout=120)
        self.wait_booted(n)

    def tables(self) -> set:
        return {line.split()[-1] for line in self.sh('nft list tables').stdout.splitlines() if line.startswith('table ')}

    def test_restart_without_a_confirm_undoes_it_and_with_one_keeps_it(self):
        self.sh('"$FW" arm 10 && "$FW" note "$FW sfnet-back s1" && "$FW" sfnet-set /tmp/sfnet.nft s1')
        self.assertIn('storageforge_sfnet', self.tables())
        self.restart(2)
        self.assertNotIn('storageforge_sfnet', self.tables())
        self.assertIn('FW-ROLLBACK reverted', self.sh('cat /var/log/fwboot.log').stdout)
        self.sh('! test -e /etc/storageforge/firewall/sfnet.nft && ! test -e /etc/storageforge/firewall/pending.sf-fw-rollback')

        self.sh('"$FW" arm 10 && "$FW" note "$FW sfnet-back s2" && "$FW" sfnet-set /tmp/sfnet.nft s2 && "$FW" confirm')
        self.restart(3)
        self.assertIn('storageforge_sfnet', self.tables())
        self.sh('cmp /tmp/sfnet.nft /etc/storageforge/firewall/sfnet.nft')

    def test_a_network_line_is_left_to_boot_late(self):
        self.sh('"$FW" arm 10 && "$FW" note "$FW sfnet-back s1" && "$FW" sfnet-set /tmp/sfnet.nft s1 && "$FW" note "touch /tmp/net-undone"')
        self.restart(2)
        self.assertIn('storageforge_sfnet', self.tables())
        self.sh('! test -e /tmp/net-undone && test -e /etc/storageforge/firewall/pending.sf-fw-rollback')
        self.assertIn('FW-ROLLBACK reverted', self.sh('"$FW" boot-late').stdout)
        self.assertNotIn('storageforge_sfnet', self.tables())
        self.sh('test -e /tmp/net-undone && ! test -e /etc/storageforge/firewall/pending.sf-fw-rollback')

    def test_two_units_in_one_window_revert_apart(self):
        self.sh('"$FW" arm 10 && "$FW" note "$FW sfnet-back s1" && "$FW" sfnet-set /tmp/sfnet.nft s1')
        self.sh('"$FW" arm 10 sf-lock-rollback && "$FW" note sf-lock-rollback "$FW lock-back l1" && "$FW" lock-set /tmp/lock.nft l1')
        self.sh('"$FW" confirm sf-lock-rollback')
        self.restart(2)
        self.assertEqual(self.tables() & {'storageforge_sfnet', 'storageforge_lockdown'}, {'storageforge_lockdown'})
        # the lockdown's timer fires in a later window, with an sfnet change confirmed beside it
        self.sh('"$FW" arm 10 && "$FW" note "$FW sfnet-back s2" && "$FW" sfnet-set /tmp/sfnet.nft s2 && "$FW" confirm')
        self.sh('"$FW" arm 10 sf-lock-rollback && "$FW" note sf-lock-rollback "$FW lock-off"')
        self.sh('"$FW" revert sf-lock-rollback')
        self.assertEqual(self.tables() & {'storageforge_sfnet', 'storageforge_lockdown'}, {'storageforge_sfnet'})
        self.restart(3)
        self.assertEqual(self.tables() & {'storageforge_sfnet', 'storageforge_lockdown'}, {'storageforge_sfnet'})
        stubs = self.sh('cat /var/log/stubs.log').stdout
        self.assertIn('--unit=sf-lock-rollback', stubs)
        self.assertIn('revert sf-lock-rollback', stubs)

    def test_the_forward_drop_counts_injected_frames(self):
        self.sh('"$FW" sfnet-set /tmp/sfnet.nft s1')
        self.put('/tmp/probe.nft', PROBE)
        r = self.sh(WIRE + 'nft -f /tmp/probe.nft\n' + SEND + 'sleep 0.2\nnft -j list ruleset\n', env={'INJECT': INJECT})
        got = counters(r.stdout[r.stdout.index('{"nftables"'):])
        self.assertEqual((got['sfnet-fwd-to-edge'], got['sfnet-fwd-from-edge']), (5, 3))
        self.assertEqual((got['probe-to-edge'], got['probe-to-sf'], got['probe-to-lan']), (0, 0, 2))


if __name__ == '__main__':
    unittest.main()
