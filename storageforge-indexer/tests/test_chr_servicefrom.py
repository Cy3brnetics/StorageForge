"""ros-service-from on a real RouterOS CHR (netdevice.service_from, mgmtgw.service_text): after the change the router lets winbox, the
API and SSH in from the gateway's address alone, and with no confirm its own timer takes the change back.

A throwaway CHR in QEMU with two NICs, each on its own user-mode network: what arrives through the first comes from 10.0.2.2 (here,
the gateway's LAN address), what arrives through the second from 10.0.3.2 (anyone else on the LAN). The change is the very text the
report sends, applied with the applier a device change uses (netdevice.RouterOsApply: the backup and the scheduler first), over SSH
through the first NIC, and never confirmed.

Needs SF_CHR_IMAGE (a CHR raw or qcow2 image, read only: the VM writes to an overlay of its own), qemu-system-x86_64, qemu-img,
ssh, ssh-keygen and /dev/kvm. About four minutes: a boot, then the router's reboot into its backup.
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from storageforge_index import mgmtgw, netdevice, rostranspiler

IMAGE = os.environ.get('SF_CHR_IMAGE', '')
TOOLS = all(shutil.which(t) for t in ('qemu-system-x86_64', 'qemu-img', 'ssh', 'ssh-keygen'))
READY = bool(IMAGE and Path(IMAGE).is_file() and TOOLS and os.access('/dev/kvm', os.R_OK | os.W_OK))
PROVISION = Path(__file__).resolve().parent.parent / 'examples' / 'lab' / 'provision'
PASSWORD = 'labpass-123'
ROLLBACK = 60


def _free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(('127.0.0.1', 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


def answers(port, wait=3.0) -> bool:
    """Whether the router lets this connection in: one it refuses for the service's address list is closed at once (an empty read);
    one it lets in stays open (winbox and the API wait for the client) or greets (SSH)."""
    try:
        s = socket.create_connection(('127.0.0.1', port), timeout=wait)
    except OSError:
        return False
    try:
        s.settimeout(wait)
        try:
            return s.recv(64) != b''
        except (TimeoutError, socket.timeout):
            return True
        except OSError:
            return False
    finally:
        s.close()


def greets(port, wait=3.0) -> bool:
    """Whether SSH on this port says its banner: the router is up and lets this side in."""
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=wait) as s:
            s.settimeout(wait)
            return s.recv(64).startswith(b'SSH-')
    except OSError:
        return False


@unittest.skipUnless(READY, 'needs SF_CHR_IMAGE, qemu-system-x86_64, qemu-img, ssh, ssh-keygen and /dev/kvm')
class ServiceFromOnAChr(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix='sf-chr-'))
        try:
            cls._boot()
        except BaseException:
            cls._down()
            raise

    @classmethod
    def _boot(cls):
        d = cls.dir
        fmt = 'qcow2' if IMAGE.endswith('.qcow2') else 'raw'
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', fmt, '-b', os.path.abspath(IMAGE), str(d / 'chr.qcow2')], check=True)
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(d / 'key')], check=True)
        console, cls.ssh_a, win_a, api_a, cls.ssh_b, win_b, api_b = _free_ports(7)
        cls.ports = {'gateway': {'ssh': cls.ssh_a, 'winbox': win_a, 'api': api_a}, 'other': {'ssh': cls.ssh_b, 'winbox': win_b, 'api': api_b}}
        fwd = lambda p: f'hostfwd=tcp:127.0.0.1:{p["ssh"]}-:22,hostfwd=tcp:127.0.0.1:{p["winbox"]}-:8291,hostfwd=tcp:127.0.0.1:{p["api"]}-:8728'      # noqa: E731
        cls.qemu = subprocess.Popen(['qemu-system-x86_64', '-enable-kvm', '-m', '256', '-display', 'none', '-serial', f'tcp:127.0.0.1:{console},server=on,wait=off',
                                     '-drive', f'file={d / "chr.qcow2"},if=virtio', '-netdev', f'user,id=n1,net=10.0.2.0/24,{fwd(cls.ports["gateway"])}',
                                     '-device', 'virtio-net-pci,netdev=n1', '-netdev', f'user,id=n2,net=10.0.3.0/24,{fwd(cls.ports["other"])}',
                                     '-device', 'virtio-net-pci,netdev=n2'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sys.path.insert(0, str(PROVISION))
        try:
            from router import Console
        finally:
            sys.path.remove(str(PROVISION))
        c = Console(console)
        c.connect(time.time() + 60)
        prompt = r'\] (?:/[^\n]*)?> $'
        c.wait(r'Login: $', 240, poke='\r')
        c.send('admin+cet512w\r')
        c.wait(r'Password: $', 20)
        c.send('\r')
        m = c.wait(r'\[Y/n\]:? *$|new password> *$|' + prompt, 30)
        if 'Y/n' in m[0]:
            c.send('n\r')
            m = c.wait(r'new password> *$|' + prompt, 30)
        if 'new password' in m[0]:
            c.send(f'{PASSWORD}\r')
            c.wait(r'repeat new password> *$', 20)
            c.send(f'{PASSWORD}\r')
            c.wait(prompt, 30)
        pub = (d / 'key.pub').read_text().strip()
        for cmd in ('/ip/address/add address=10.0.3.15/24 interface=ether2', f'/file/add name=k.pub contents="{pub}"'):
            c.send(cmd + '\r')
            c.wait(prompt, 30)
        time.sleep(1)
        c.send('/user/ssh-keys/import public-key-file=k.pub user=admin\r')
        c.wait(prompt, 30)
        c.send('/quit\r')
        c.sock.close()
        until = time.time() + 60
        while time.time() < until:
            try:
                if 'ok' in cls.ros(':put ok', timeout=10):
                    return
            except Exception:
                time.sleep(2)
        raise RuntimeError('the CHR does not answer SSH with the key')

    @classmethod
    def ros(cls, command, timeout=30):
        """A RouterOS command over SSH through the first NIC, as the controller's session through the gateway: what it says."""
        p = subprocess.run(['ssh', '-i', str(cls.dir / 'key'), '-o', 'UserKnownHostsFile=/dev/null', '-o', 'StrictHostKeyChecking=no', '-o', 'IdentitiesOnly=yes',
                            '-o', 'BatchMode=yes', '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=5', '-p', str(cls.ssh_a), 'admin@127.0.0.1', command],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
        if p.returncode == 255:
            raise OSError(p.stderr.strip() or 'ssh failed')
        return p.stdout + p.stderr

    @classmethod
    def _down(cls):
        q = getattr(cls, 'qemu', None)
        if q is not None:
            q.terminate()
            try:
                q.wait(20)
            except subprocess.TimeoutExpired:
                q.kill()
        shutil.rmtree(cls.dir, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls._down()

    def allowed_from(self):
        """{side: {service: whether it answers}}."""
        return {side: {svc: answers(port) for svc, port in ports.items()} for side, ports in self.ports.items()}

    def test_the_services_answer_the_gateway_alone_and_the_timer_takes_it_back(self):
        everyone = {'gateway': {'ssh': True, 'winbox': True, 'api': True}, 'other': {'ssh': True, 'winbox': True, 'api': True}}
        self.assertEqual(self.allowed_from(), everyone, 'before: every service answers both sides')
        text = mgmtgw.service_text(['10.0.2.2/32'])
        compiled = rostranspiler.compile_text(text, 'routeros')
        self.assertEqual(compiled['unsupported'], [])
        applier = netdevice.RouterOsApply(987001)
        applier.plant(self.ros, ROLLBACK)
        planted = time.time()
        applier.apply(self.ros, compiled)
        said = self.ros('/ip/service/print detail without-paging')
        for svc in ('winbox', 'api', 'api-ssl', 'www', 'www-ssl', 'ssh'):
            self.assertRegex(said, rf'name="{re.escape(svc)}"[^\n]*(\n[^\n]*)*?(address|available-from)=10\.0\.2\.2/32', svc)
        got = self.allowed_from()
        self.assertEqual(got['gateway'], {'ssh': True, 'winbox': True, 'api': True}, 'the gateway is let in')
        self.assertEqual(got['other'], {'ssh': False, 'winbox': False, 'api': False}, 'anyone else is not')
        # nobody confirms: the router's own scheduler loads the backup when the time is up, which reboots it into what it had
        time.sleep(max(0, planted + ROLLBACK - time.time()))
        until = time.time() + 300
        while time.time() < until and not greets(self.ports['other']['ssh'], 2):
            time.sleep(3)
        self.assertTrue(greets(self.ports['other']['ssh']), 'the router took the change back by itself')
        time.sleep(5)
        self.assertEqual(self.allowed_from(), everyone, 'after the timer: every service answers both sides again')
        self.assertNotRegex(self.ros('/ip/service/print detail without-paging'), r'10\.0\.2\.2/32')


if __name__ == '__main__':
    unittest.main()
