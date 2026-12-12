"""Monitoring-only hosts (roadmap section 11.5, "Hosts by mode"): a host the controller has no SSH scan key and no deploy access for,
where storageforge-agentctl is the only way in and the agent is the only way the controller hears of it.

    register(conn, name, address, port, arch, actor)   the host, and its agent switched on, in mode 'monitoring'
    setup(db, name, actor)              the setup script an admin runs by hand as root on the host, the same one a deploy sends,
                                        and the program it installs (by size and sha256): nothing reaches the host from here. For
                                        an enrolled agent it carries the manifest the host runs signed again (agent.manifest-resign)
    adopt(db, name, line, actor)        the line the setup printed (the host's machine id and SSH host key), pasted by an admin: the
                                        host key is pinned (a person compared it, as Keys → Confirm does), the machine id recorded,
                                        and the agent enrolled through storageforge-agentctl as on any host
    adopt_again(db, name, line, actor)  an enrolled host set up again by hand (to get this release's storageforge-agentctl and post-
                                        quantum signatures): the line is taken only from the same machine with the same host key,
                                        and says what became of the manifest there (manifest=: signed again, set aside or none);
                                        then the controller's ML-DSA twin is recorded and the agent's plugins applied again. Nothing is
                                        enrolled and no host key pinned: the agent keeps its identity
    monitoring_only(conn, host)         whether a host is one
    refusal(conn, host, what)           the words for a feature a monitoring-only host does not get, or None

What a monitoring-only host gets: everything the agent reads, live (health, logs, disks, network, files, the scan plugin's inventory and
its mounts, the sentinel's events), wipe and stop, and a console that turns SSH on for one session through storageforge-agentctl
(agentconsole.py). What it does not get, and why: change plans, deploys, Moves, sends, clone, holds and quarantine all act over SSH as
root, which this controller does not have there. Adding SSH access later is an upgrade, not a reinstall.
"""
from __future__ import annotations

import base64
import hashlib
import re

from . import agentwatch, deploy, hostkeys, sfagent
from .db import Database
from .sshwire import fingerprint_of_blob

NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}')
ADDRESS_RE = re.compile(r'[A-Za-z0-9.:_\[\]-]{1,255}')
ADOPT_RE = re.compile(r'storageforge-agent-adopt ([0-9a-f]{32}) ssh-ed25519 ([A-Za-z0-9+/]{68})')
FEATURES = ('change plans', 'deploys', 'Moves', 'sends', 'clone', 'holds', 'quarantine')
WHY = ('{host} is monitoring only: the controller reaches it through storageforge-agentctl alone, which runs the agent and nothing else, '
       'so {what} cannot be done there. Set up SSH access to the host to have it')


class MonitoringError(RuntimeError):
    pass


NO_WINDOWS = 'a native Windows agent is not shipped yet: a Windows host cannot be set up for monitoring only'


def monitoring_only(conn, host: str) -> bool:
    return conn.scalar("SELECT count(*) FROM agents WHERE host = :h AND mode = 'monitoring' AND enabled = 1", {'h': deploy.canonical(conn, host)}) > 0


def refusal(conn, host: str, what: str) -> str | None:
    """The reason a feature is not offered on this host, or None when it is not a monitoring-only host."""
    name = deploy.canonical(conn, host)
    return WHY.format(host=name, what=what) if monitoring_only(conn, name) else None


def host_os(conn, host: str) -> str:
    """Operating system family recorded for a monitoring-only host ('linux' or 'windows')."""
    import json
    inv = conn.scalar('SELECT inventory_json FROM hosts WHERE lower(hostname) = lower(:h)', {'h': deploy.canonical(conn, host)})
    inv = (inv if isinstance(inv, dict) else json.loads(inv or '{}')) or {}
    for line in str(inv.get('packages') or '').splitlines():
        if line.startswith('os\t'):
            val = line.split('\t', 1)[1].strip().lower()
            if val in ('linux', 'windows'):
                return val
    return 'linux'


def windows_setup_script(signing_pub: str, login_pub: str, program_sha256: str, program_size: int) -> str:
    """PowerShell setup script for a native Windows service monitoring-only agent managed over OpenSSH for Windows. Nothing offers it
    while NO_WINDOWS stands (register, setup and adopt refuse a Windows host). Before that is lifted it still needs: storageforge-agent.exe
    delivered and checked as storageforge-agentctl.exe is, and one lockdown, agent/src/windows.rs openssh_match_block's, in place of the
    restrict,command line below. What it does already: it adds its key to administrators_authorized_keys and keeps every key there."""
    lines = [
        '# Run from an elevated Administrator PowerShell prompt on the Windows host:',
        '#   powershell -ExecutionPolicy Bypass -File .\\storageforge-agent-setup.ps1 .\\storageforge-agentctl.exe',
        'param([Parameter(Mandatory=$true)][string]$AgentCtlExe)',
        '$ErrorActionPreference = "Stop"',
        f'$ExpectedSize = {int(program_size)}',
        f'$ExpectedSha = "{program_sha256}"',
        '$Item = Get-Item -LiteralPath $AgentCtlExe',
        'if ($Item.Length -ne $ExpectedSize) { throw "storageforge-agentctl.exe size mismatch" }',
        '$Hash = (Get-FileHash -LiteralPath $AgentCtlExe -Algorithm SHA256).Hash.ToLowerInvariant()',
        'if ($Hash -ne $ExpectedSha) { throw "storageforge-agentctl.exe sha256 mismatch" }',
        r'$ProgDir = "C:\Program Files\StorageForge\Agent"',
        r'$DataDir = "C:\ProgramData\StorageForge\Agent"',
        r'New-Item -ItemType Directory -Force -Path $ProgDir, "$DataDir\etc", "$DataDir\manifest", "$DataDir\state", "$ProgDir\plugins" | Out-Null',
        r'Copy-Item -Force -LiteralPath $AgentCtlExe -Destination "$ProgDir\storageforge-agentctl.exe"',
        'icacls $DataDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null',
        f"$SignerLine = '{sfagent.signers_line(signing_pub)}'",
        r'Set-Content -Path "$DataDir\etc\controller_signers" -Value $SignerLine -Encoding Ascii',
        r'$AuthLine = "restrict,command=`"C:\\Program Files\\StorageForge\\Agent\\storageforge-agentctl.exe`" ' + login_pub.strip() + '"',
        # added after the keys already there, once: Set-Content would drop every other administrator's key
        r'$AuthFile = "C:\ProgramData\ssh\administrators_authorized_keys"',
        r'$Have = if (Test-Path -LiteralPath $AuthFile) { @(Get-Content -LiteralPath $AuthFile) } else { @() }',
        r'if ($Have -notcontains $AuthLine) { Add-Content -LiteralPath $AuthFile -Value $AuthLine -Encoding Ascii }',
        'icacls "C:\\ProgramData\\ssh\\administrators_authorized_keys" /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" | Out-Null',
        r'$BinPath = "`"C:\Program Files\StorageForge\Agent\storageforge-agent.exe`" run --etc `"C:\ProgramData\StorageForge\Agent\etc`" --manifest `"C:\ProgramData\StorageForge\Agent\manifest`" --state `"C:\ProgramData\StorageForge\Agent\state`""',
        'if (Get-Service -Name StorageForgeAgent -ErrorAction SilentlyContinue) { Stop-Service -Name StorageForgeAgent -Force -ErrorAction SilentlyContinue }',
        'sc.exe create StorageForgeAgent binPath= $BinPath start= auto DisplayName= "StorageForge Monitoring Agent" | Out-Null',
        '$Mid = ((Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Cryptography").MachineGuid -replace "[^0-9a-fA-F]", "").ToLowerInvariant().PadRight(32, "0").Substring(0, 32)',
        '$HostKey = (Get-Content "C:\\ProgramData\\ssh\\ssh_host_ed25519_key.pub" -TotalCount 1).Trim().Split(" ")[0..1] -join " "',
        'Write-Output "storageforge-agent-adopt $Mid $HostKey"',
    ]
    return '\n'.join(lines) + '\n'


def register(conn, name: str, address: str, port: int, arch: str, actor: str, os_family: str = 'linux') -> dict:
    if not NAME_RE.fullmatch(name or '') or not ADDRESS_RE.fullmatch(address or '') or not 0 < int(port) < 65536:
        raise MonitoringError('a monitoring-only host is a name, an address and an SSH port')
    arch = {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(arch, arch)
    if arch not in ('x86_64', 'aarch64'):
        raise MonitoringError('the agent is built for x86_64 and arm64')
    os_family = (os_family or 'linux').strip().lower()
    if os_family not in ('linux', 'windows'):
        raise MonitoringError('monitoring-only hosts support linux or windows')
    if os_family == 'windows':
        raise MonitoringError(NO_WINDOWS)
    with conn.tx():
        if conn.scalar('SELECT count(*) FROM hosts WHERE lower(hostname) = lower(:h) OR ssh_host = :a', {'h': name, 'a': address}):
            raise MonitoringError(f'{name} or {address} is a host the controller has already: switch the agent on for it instead')
        if conn.scalar('SELECT count(*) FROM network_devices WHERE name = :n', {'n': name}):
            raise MonitoringError(f'{name} is a network device: routers, firewalls, switches and appliances stay agentless')
        import json
        conn.execute(f"""INSERT INTO hosts (hostname, ssh_host, ssh_user, ssh_port, inventory_json) VALUES (:h, :a, :u, :p, {conn.jsonp(':inv')})""",
                     {'h': name, 'a': address, 'u': sfagent.MANAGER, 'p': int(port), 'inv': json.dumps({'packages': f'arch\t{arch}\nos\t{os_family}', 'source': 'agent', 'label': agentwatch.LABEL})})
        sfagent.switch(conn, name, True, actor)
        sfagent._save(conn, name, actor, mode='monitoring', detail='set up the agent on the host by hand, then paste the line the setup printed')
        return sfagent.get(conn, name)


def _windows_agentctl(arch: str) -> bytes:
    """storageforge-agentctl.exe for Windows, from STORAGEFORGE_AGENT_DIR/ARCH. There is no fallback: the Linux program is no Windows
    executable, and a setup that checked its size and hash would only fail on the host."""
    import os
    from pathlib import Path
    if arch not in ('x86_64', 'aarch64'):
        raise MonitoringError('the agent is built for x86_64 and arm64')
    folder = os.environ.get('STORAGEFORGE_AGENT_DIR', '').strip()
    exe = Path(folder) / arch / 'storageforge-agentctl.exe' if folder else None
    if not exe or not exe.is_file():
        raise MonitoringError(f'no storageforge-agentctl.exe for {arch} in STORAGEFORGE_AGENT_DIR')
    data = exe.read_bytes()
    if not data.startswith(b'MZ') or len(data) > 32 * 1024 * 1024:
        raise MonitoringError(f'{exe} is not a Windows executable')
    return data


def setup(db: Database, name: str, actor: str | None = None) -> dict:
    """The setup an admin runs by hand on a monitoring-only host. For an enrolled agent it carries the manifest the host runs, this
    controller's own copy of it, signed again with both keys (sfagent.resigned_in_force): a signature made on every download, so each
    is in the audit log (agent.manifest-resign), with which manifest it was."""
    from .vault import actor_name
    actor = actor or actor_name()
    conn = db.connect()
    try:
        name = deploy.canonical(conn, name)
        if not monitoring_only(conn, name):
            raise MonitoringError(f'{name} is not a monitoring-only host: its agent is set up through its deploy access')
        if host_os(conn, name) == 'windows':
            raise MonitoringError(NO_WINDOWS)
        arch = sfagent.host_arch(conn, name)
        program = sfagent.pq_program(conn, name, sfagent.INSTALL_OLD)
        row = sfagent.get(conn, name)
        from .vault import Vault
        with Vault(db, conn).unlock() as v:
            signing_pub, login_pub = sfagent.ensure_keys(v)
            mldsa_pub = sfagent.ensure_pq_key(v)
            # an enrolled host is set up again from this script: its manifest in force goes signed again beside the twin it pins
            resigned = sfagent.resigned_in_force(v, conn, name) if row and row['fingerprint'] and row['state'] in ('running', 'stopped') else None
        if resigned:
            sfagent._audit(db, conn, actor, 'agent.manifest-resign', 'ok', name, row['fingerprint'],
                           {'how': 'setup-download', 'sha256': resigned['sha'], 'counter': resigned['counter']})
        sha = hashlib.sha256(program).hexdigest()
        return {'host': name, 'platform': 'linux', 'arch': arch,
                'script': sfagent.setup_script(signing_pub, login_pub, program, mldsa_pub=mldsa_pub,
                                               in_force=(resigned['sha'], resigned['signature']) if resigned else None),
                'program_sha256': sha, 'program_size': len(program),
                'how': 'Copy storageforge-agentctl and this script to the host, then as root: bash storageforge-agent-setup.sh ./storageforge-agentctl. '
                       'It checks the program by size and sha256, makes the two accounts and the one sudoers line, and prints a line '
                       'beginning storageforge-agent-adopt: compare the host key in it with the host\'s own (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) '
                       'and paste it here.'}
    finally:
        conn.close()


def _pin(conn, address: str, port: int, key_b64: str, actor: str) -> str:
    """Pins the host key an admin pasted, as Keys → Confirm pins one a person compared. A key already pinned for that address that
    is another one is refused: that is what a machine in the middle would look like."""
    from .remote import known_host_keys, known_hosts_name
    from .runner import known_hosts_path
    fp = fingerprint_of_blob(base64.b64decode(key_b64))
    kh = known_hosts_path()
    pinned = known_host_keys(address, port, str(kh))
    if pinned and fp not in pinned:
        raise MonitoringError(f'The controller holds another host key for {address}: {", ".join(pinned)}. If the host was reinstalled, '
                              'forget the old key first (storageforge-index hosts rekey)')
    if not pinned:
        with kh.open('a') as f:
            f.write(f'{known_hosts_name(address, port)} ssh-ed25519 {key_b64}\n')
    hostkeys.remember(conn, address, port, fp, actor)
    return fp


def adopt(db: Database, name: str, line: str, actor: str, install_podman: bool = False) -> dict:
    conn = db.connect()
    try:
        name = deploy.canonical(conn, name)
        row = sfagent.get(conn, name)
        if not row or row.get('mode') != 'monitoring' or not row['enabled']:
            raise MonitoringError(f'{name} is not a monitoring-only host')
        if row['state'] in ('running', 'stopped'):
            raise MonitoringError(f'{name} has an agent enrolled already: to set it up again, paste the line into Set up again on its line '
                                  '(storageforge-index agent setup-again HOST --line LINE); to enroll another, remove it first')
        if host_os(conn, name) == 'windows':
            raise MonitoringError(NO_WINDOWS)
        m = ADOPT_RE.search(line or '')
        if not m:
            raise MonitoringError('that is not the line the setup printed: storageforge-agent-adopt, the machine id, then ssh-ed25519 and the host key')
        if not sfagent._twin_named(conn, line):
            # before the host key is pinned or anything enrolled: an agent enrolled behind Ed25519 alone would be refused every apply
            raise MonitoringError(f'that line names no mldsa87= of {sfagent.PQ_KEY} of this vault: the setup that printed it pinned the controller\'s '
                                  'Ed25519 key alone (one downloaded before this release, or run with an older storageforge-agentctl). Nothing was '
                                  'pinned or enrolled: get the setup instructions again, run that setup on the host, and paste the line it prints')
        machine, key = m.group(1), m.group(2)
        address, port = conn.all('SELECT ssh_host, ssh_port FROM hosts WHERE hostname = :h', {'h': name})[0]
        fp = _pin(conn, address, int(port or 22), key, actor)
        import json
        conn.execute('UPDATE hosts SET machine_id = :m, host_keys = :k WHERE hostname = :h', {'m': machine, 'k': json.dumps([fp]), 'h': name})
        sfagent._save(conn, name, actor, host_key=f'ssh-ed25519 {key}', detail='')
        sfagent.record_pq(conn, name, line, actor)       # the line names the ML-DSA key the setup pinned, when it pinned one
        image, image_sig = sfagent.agent_image(), sfagent.image_signature()
        try:
            got = sfagent.enroll_set_up(db, conn, name, row, actor, image, image_sig, install_podman=install_podman)
        except Exception as exc:
            sfagent._save(conn, name, actor, state='failed', detail=str(exc))
            raise
        return got | {'host_key': fp, 'mode': 'monitoring'}
    finally:
        conn.close()


def adopt_again(db: Database, name: str, line: str, actor: str) -> dict:
    """The line the setup printed when an admin ran it again by hand on an enrolled monitoring-only host. It is taken only when its
    machine id is the one on record and its host key is the one pinned for the agent: anything else is what another machine would
    look like, and the remedy then is to remove the agent and adopt the host anew. Then as sfagent.setup_again after its setup."""
    conn = db.connect()
    try:
        name = sfagent.setup_again_precheck(conn, name)
        row = sfagent.get(conn, name)
        if row.get('mode') != 'monitoring':
            raise MonitoringError(f'{name} is not a monitoring-only host: its agent is set up again through its deploy access, with no line to paste')
        m = ADOPT_RE.search(line or '')
        if not m:
            raise MonitoringError('that is not the line the setup printed: storageforge-agent-adopt, the machine id, then ssh-ed25519 and the host key')
        machine = conn.scalar('SELECT machine_id FROM hosts WHERE hostname = :h', {'h': name})
        if m.group(1) != machine or f'ssh-ed25519 {m.group(2)}' != row.get('host_key'):
            sfagent._audit(db, conn, actor, 'agent.setup-again', 'denied', name, row['fingerprint'],
                           {'how': 'adopt-line', 'machine_matches': m.group(1) == machine, 'host_key_matches': f'ssh-ed25519 {m.group(2)}' == row.get('host_key')})
            raise MonitoringError(f'that line is from another machine than the agent on {name} was adopted on (its machine id or its SSH host key '
                                  'is not the one on record): nothing was taken. If the host was reinstalled, remove the agent and adopt the host anew')
        try:
            # what became of the manifest on the host comes in the line too (manifest=), the only thing of the setup's output pasted here
            return sfagent.finish_setup_again(db, conn, name, row, actor, line, 'adopt-line', sfagent.adopt_outcome(line)) | {'mode': 'monitoring'}
        except Exception as exc:
            sfagent._save(conn, name, actor, detail=f'set up again: {exc}')
            sfagent._audit(db, conn, actor, 'agent.setup-again', 'failed', name, row['fingerprint'],
                           {'how': 'adopt-line', 'error': str(exc)[:500], 'manifest': getattr(exc, 'manifest', None),
                            # taking the line signs the controller's copy again where the setup did (finish_setup_again), and stores it
                            # for the receiver to hand out before the apply that may fail
                            'resigned': sfagent._resigned(getattr(exc, 'resigned', None))})
            raise
    finally:
        conn.close()
