"""The crypto inventory: every place StorageForge uses public-key crypto, and what each one uses now (docs/security.md, "Crypto inventory").

By the owner's directive (2026-12-03: CNSA 2.0, NIST IR 8547), StorageForge is post-quantum everywhere, and classical crypto is
allowed in two forms only: an explicit exception someone recorded (who, when, why, until), or a place where no post-quantum option
exists at all, listed with the reason. This page is how that rule stays visible. Each row has one status:

    pq                    post-quantum only, or symmetric crypto with 256-bit keys, which a quantum computer does not break
    hybrid                classical and post-quantum together: a flaw in either half alone opens nothing
    classical-exception   classical, under an exception someone recorded; who, when, why and until are in the detail
    classical-no-pq       classical, because no post-quantum option exists there yet; the reason is in the detail
    needs-action          classical that should not be; the fix is in the action

inventory(conn) reads what the post-quantum packages record (agentwatch, enclave, pqsign, pqpolicy, pqtls, sfnetwork, tbadapters)
and never decides anything again itself. It never raises for missing state and never waits on the network: no SSH probe (it reads
the probes pqpolicy stored), and the key enclave only when one is running, within its usual three-second timeout.

ACCOUNTED, at the end, maps each source file that names a classical public-key primitive to the row that covers it. The guard test
(tests/test_wave_pqinventory.py) scans the source tree and fails on a use no row accounts for: a new classical use cannot slip in
without a row here saying what it is and why.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import time
from pathlib import Path

STATUSES = ('pq', 'hybrid', 'classical-exception', 'classical-no-pq', 'needs-action')
SECTIONS = (('channels', 'Our channels'), ('signatures', 'Signatures'), ('ssh', 'SSH'), ('tls', 'TLS'), ('wireguard', 'WireGuard'),
            ('other', 'Other public-key crypto'), ('symmetric', 'Symmetric crypto'))
# The agent's release signers are compiled into storageforge-agent and storageforge-agentctl (agent/build.rs). The app reads the file
# where the sources are beside it; an installation without them says so.
AGENT_RELEASE_SIGNERS = Path(__file__).resolve().parent.parent / 'agent' / 'release_signers'
AGENT_RELEASE_NAMESPACES = ('storageforge-plugin', 'storageforge-agent-image')
RELEASE_KEY_ACTION = ('Make an ML-DSA-87 release key (python -m storageforge_index.pqsign keygen --out release.mldsa87), add the line it '
                      'prints to {where} beside the ssh-ed25519 line, and sign again with both keys')
# The enclave image is signed by CI, which stops once allowed_signers names an mldsa87 key it was given no seed for: the seed first.
RELEASE_KEY_ACTION_CI = ('Make an ML-DSA-87 release key (python -m storageforge_index.pqsign keygen --out release.mldsa87), add its seed '
                         'to CI\'s secrets in both forges (STORAGEFORGE_RELEASE_MLDSA_KEY), then the line it prints to {where} beside the '
                         'ssh-ed25519 line, and sign again with both keys: until CI has the seed, the images it publishes carry Ed25519 '
                         'alone, which a server that pinned the line refuses')
# The release tags of the four branches (vX.Y.Z, vX.Y.Z-mcp, -proxy, -mcp-proxy) are signed with git tag -s and the owner's SSH key, and
# docker/update/storageforge-update checks them against docker/update/release_signers before it installs one.
RELEASE_TAGS_EXCEPTION = ('Exception recorded on 2026-12-12 at the owner\'s direction, when release tags were made for all four branches; '
                          'until the release key has its ML-DSA-87 half and storageforge-update checks a hybrid signature beside the tag. '
                          'Why: git signs a tag with OpenPGP, X.509 or SSH, none of them post-quantum, and storageforge-update checks it '
                          'on the Docker host with git and ssh-keygen alone, before any code of the release is trusted. The signed tag '
                          'must also name the release it is stored as, so an old signed release pushed under a newer name is refused.')
# The sign-in service (authelia.py) sits beside the app on the compose network; the proxy asks it about every request over TLS 1.3.
AUTHELIA_HOP_EXCEPTION = ('Exception recorded on 2026-12-12, when Authelia became the sign-in service at the owner\'s direction. The key '
                          'exchange on the hop from the proxy to it is hybrid (X25519MLKEM768 first, as the proxy offers its clients); the '
                          'internal certificate that hop checks is ECDSA on P-256, made by storageforge-index authelia init and trusted '
                          'by name on that one hop alone, because Authelia\'s TLS (Go) has no post-quantum signature for a certificate yet. '
                          'Until it has: the hop never leaves the compose network, and a forged certificate would need the key in the '
                          'sf-authelia-tls volume. The same holds for the hop back, where the sign-in service mails its confirmation codes '
                          'to the app (codecatch.py, STARTTLS, TLS 1.3, OpenSSL\'s hybrid groups first): the app\'s certificate there, '
                          'smtp.crt, is ECDSA P-256 too, signed by the internal one, and checked against it alone.')
HYBRID_SSH_NOTE = 'every post-quantum SSH key exchange the controller allows is hybrid: X25519 or P-256 together with ML-KEM or NTRU Prime'
PURE_PQ_TLS = ('MLKEM512', 'MLKEM768', 'MLKEM1024')
SCAN_SIGNING_ACTION = ('If the host\'s openssl is older than 3.5, upgrade it; then run the read-only scan access setup again (Access → Set up '
                       'read-only access, or storageforge-index access script): it makes the ML-DSA-87 key, and the controller pins it.')


def row(id: str, area: str, item: str, mechanism: str, status: str, detail: str = '', action: str = '', **where) -> dict:
    """One line of the inventory. where: host, device, address (a host not scanned yet) or peer, when the row is about one, and hosts
    when it is about several. The web shows a row with host, address or hosts only to hosts.view, and with device only to devices.view
    (routes_pq.visible_inventory): a row about a machine must say which."""
    assert status in STATUSES, status
    return {'id': id, 'area': area, 'item': item, 'mechanism': mechanism, 'status': status, 'detail': detail, 'action': action,
            **{k: v for k, v in where.items() if v is not None}}


def _day(ts) -> str:
    return time.strftime('%Y-%m-%d', time.gmtime(int(ts))) if ts else ''


def _scalar(conn, sql: str, params: dict | None = None, default=None):
    """A count or a value from a table that may not be there yet (before its migration): the default then."""
    try:
        v = conn.scalar(sql, params or {})
    except Exception:
        return default
    return default if v is None else v


def _counts(conn, sql: str, params: dict | None = None) -> dict:
    try:
        return {str(k): int(n) for k, n in conn.all(sql, params or {})}
    except Exception:
        return {}


def _plural(counts: dict) -> str:
    return ', '.join(f'{n} {k}' for k, n in sorted(counts.items())) or 'none'


# ── 1. our channels ─────────────────────────────────────────────────
def _channels(conn) -> list[dict]:
    from . import agenttunnel, agentwatch, enclave, sfagent
    out = []
    enrolled = int(_scalar(conn, "SELECT count(*) FROM agents WHERE enabled = 1 AND fingerprint IS NOT NULL AND state NOT IN ('removed', 'wiped')", default=0))
    try:
        old = agentwatch.old_tunnels(conn)
    except Exception:
        old = {}
    out.append(row('agent-tunnel', 'Agent', 'Agent tunnel', agentwatch.PQ_TUNNEL, 'hybrid',
                   f'Every agent session: X25519 and ML-KEM-1024 together, then AES-256-GCM. The receiver speaks nothing else '
                   f'(prologue {agenttunnel.PROLOGUE.decode()}). {enrolled} enrolled agent(s), {len(old)} still on the classical tunnel.'))
    for host, why in sorted(old.items()):
        # an apply installs the image, and is refused where storageforge-agentctl predates ML-DSA-87 until the agent is set up again
        how = (f'Set up again on its line under Keys → Agents (storageforge-index agent setup-again {host}), which installs the new '
               'storageforge-agentctl and applies the image; on a monitoring-only host, run the setup by hand and paste its line into Set up again.'
               if sfagent.old_agentctl(conn, host) else 'Save its Plugins under Keys → Agents: the apply installs the image.')
        out.append(row(f'agent-tunnel:{host}', 'Agent', f'host {host}: agent tunnel', 'Noise_IK_25519_AESGCM_SHA256 (the tunnel before the post-quantum one)',
                       'needs-action', why, f'Install the new agent image on it. {how}',
                       host=host))
    noise = enclave.NOISE_NAME.decode()
    detail = f'The web app and the key enclave, protocol {enclave.PROTOCOL} (prologue {enclave.NOISE_PROLOGUE.decode()}): X25519 and ML-KEM-1024 together.'
    status, action = 'hybrid', ''
    address = enclave.address()
    if not address:
        detail += ' No key enclave runs here: the vault opens its keys in the web app, and this channel is not in use.'
    else:
        client = enclave.Enclave(address, timeout=3)
        try:
            live = (client.status().get('channel') or {}).get('noise')
        except enclave.EnclaveError as exc:
            live = None
            if exc.code == enclave.OLD_IMAGE_CODE:          # it answered, as an image from before this channel: hung up on it, or an old protocol
                detail += f' The running enclave is an image from before the post-quantum channel ({exc}): nothing that needs a key works until it is replaced.'
                status, action = 'needs-action', enclave.OLD_IMAGE
            else:
                detail += f' The enclave did not answer now ({exc}), so what it speaks is not known: the protocol above is what this app requires.'
        finally:
            client.close()
        if live:
            detail += f' The running enclave says: {live}.'
            if live != noise:
                status, action = 'needs-action', enclave.OLD_IMAGE
    out.append(row('enclave-channel', 'Key enclave', 'Key enclave channel', noise, status, detail, action))
    try:
        held = agentwatch.batch_signatures(conn)
    except Exception:
        held = {}
    pinned = int(_scalar(conn, "SELECT count(*) FROM agents WHERE enabled = 1 AND fingerprint IS NOT NULL AND mldsa_key IS NOT NULL "
                               "AND state NOT IN ('removed', 'wiped')", default=0))
    batch = 'Ed25519 + ML-DSA-87 (the agent\'s own two keys), SFSIG-MLDSA87 v1, namespace storageforge-agent-batch'
    out.append(row('agent-batch-signatures', 'Agent', 'What an agent reports', batch, 'hybrid',
                   'Each batch an agent sends is signed with its Ed25519 identity key and with an ML-DSA-87 key of its own, and the receiver takes '
                   'it only with both, by the keys pinned for that agent: a batch on Ed25519 alone is refused, whatever the agent\'s state. '
                   f'{pinned} agent(s) with both keys pinned, {len(held)} whose batches are refused now.'))
    fix = {'unpinned': 'Save its Plugins under Keys → Agents: the apply pins the ML-DSA-87 key the agent made.',
           'unpinned-old': 'Set the agent up again: Set up again on its line under Keys → Agents, or storageforge-index agent setup-again {host} '
                           '(on a monitoring-only host, run the setup by hand and paste its line into Set up again). It keeps its identity, gets the '
                           'new storageforge-agentctl, and its plugins applied again pin its ML-DSA-87 key; saving its Plugins is refused until then.',
           'changed': 'An admin who knows why the key changed accepts it on the agent\'s line (Accept new ML-DSA-87 key); otherwise remove the '
                      'agent and enroll it again.',
           'refused': 'Run Check on the agent; if something else holds its key, remove the agent and enroll it again.'}
    for host, b in sorted(held.items()):
        out.append(row(f'agent-batch-signatures:{host}', 'Agent', f'host {host}: what its agent reports', batch, 'needs-action', b['note'],
                       fix['unpinned-old' if b.get('old_agentctl') else b['state']].format(host=host), host=host))
    out.append(row('noise-static-keys', 'Agent', 'Who is speaking on both channels', 'X25519 static keys: the agent\'s Ed25519 identity key used as X25519, '
                   'the enclave\'s pinned X25519 key', 'classical-no-pq',
                   'Noise proves who is speaking with the static X25519 key. The HFS extension adds ML-KEM-1024 to the secrecy of every session, '
                   'not to the proof of who sent it, and Noise has no standard post-quantum static key yet. A recorded session stays sealed; '
                   'pretending to be an agent or the enclave would take a quantum computer at the moment of the handshake.'))
    from . import edgeconnection       # the link to the edge controller, and the edge's own rows as it last reported them (none when there is no edge)
    out += edgeconnection.inventory_rows(conn)
    return out


# ── 2. signatures ───────────────────────────────────────────────────
def _signing_key(conn, id: str, item: str, name: str, setup: str) -> dict:
    from . import pqsign
    has = bool(_scalar(conn, 'SELECT 1 FROM ssh_keys WHERE name = :n', {'n': name}))
    twin = pqsign.twin_public(conn, name)
    mech = f'Ed25519 ({name}) + ML-DSA-87 ({pqsign.twin_name(name)}), SFSIG-MLDSA87 v1'
    if twin:
        return row(id, 'Signatures', item, mech, 'hybrid', f'Both keys are in the vault. Hosts that pinned the ML-DSA-87 key take both signatures. '
                   f'ML-DSA-87 fingerprint {pqsign.fingerprint(twin)}.')
    if has:
        return row(id, 'Signatures', item, mech, 'needs-action', f'{name} is in the vault and its ML-DSA-87 twin is not yet: what it signs is Ed25519 alone.',
                   f'{setup}: the twin {pqsign.twin_name(name)} is made then, and pinned by each host set up from then on.')
    return row(id, 'Signatures', item, mech, 'hybrid', 'Not made yet: both keys are made together the first time they are needed.')


def _release(id: str, item: str, text: str | None, namespaces, where: str, missing: str, action: str | None = None) -> dict:
    from . import pqsign
    mech = 'Ed25519 (SSHSIG) + ML-DSA-87 where an mldsa87 line is there'
    action = (action or RELEASE_KEY_ACTION).format(where=where)
    if text is None:
        return row(id, 'Signatures', item, mech, 'needs-action', missing, action)
    try:
        signers = pqsign.parse_signers(text)
    except pqsign.PQSignError as exc:
        return row(id, 'Signatures', item, mech, 'needs-action', f'{where} cannot be read: {exc}', f'Fix the line in {where}.')
    ed = [line for line in signers.ssh.splitlines() if line.strip()]
    pq = [s for ns in namespaces for s in signers.for_namespace(ns)]
    if pq and ed:
        return row(id, 'Signatures', item, mech, 'hybrid', f'{where} holds {len(ed)} ssh-ed25519 and {len(pq)} mldsa87 line(s) for {", ".join(namespaces)}: '
                   'a release signature needs both.')
    if pq:
        return row(id, 'Signatures', item, mech, 'needs-action', f'{where} holds an mldsa87 line and no ssh-ed25519 line: that trusts nobody.',
                   f'Add the release key\'s ssh-ed25519 line to {where}.')
    return row(id, 'Signatures', item, mech, 'needs-action',
               f'{where} holds no mldsa87 line' + (f' ({len(ed)} ssh-ed25519 line(s): signatures are Ed25519 alone).' if ed else ' and no release key yet.'), action)


def _signatures(conn) -> list[dict]:
    from . import deploy, enclave_vm, pqsign, sfagent, sfnetwork, toolbox
    out = [_signing_key(conn, 'deploy-signing', 'Deploy signing key', deploy.SIGNING_KEY, 'Set up deploy access on a host'),
           _signing_key(conn, 'agent-signing', 'Agent signing key', sfagent.SIGNING_KEY, 'Enroll or set up an agent')]
    try:
        verifiers = pqsign.verifiers(conn)
    except Exception:
        verifiers = []
    for v in verifiers:
        what = f'host {v["host"]}: {v["verifier"]}'
        if v.get('needs') == 'openssl':
            out.append(row(f'verifier:{v["kind"]}:{v["host"]}', 'Signatures', what, 'Ed25519 alone (ML-DSA-87 pinned, not checked)', 'needs-action',
                           f'Set up preferred: its openssl cannot verify ML-DSA-87 (OpenSSL 3.5 or later can), so every run is checked with the '
                           f'Ed25519 signature alone. Pinned ML-DSA-87 key SHA-256 {v["mldsa_sha256"][:16]}…; its last run or probe said so.',
                           v['setup_again'][0].upper() + v['setup_again'][1:] + '.', host=v['host']))
        elif v['setup_again']:
            out.append(row(f'verifier:{v["kind"]}:{v["host"]}', 'Signatures', what, 'Ed25519 alone', 'needs-action',
                           'Set up before post-quantum signatures: it pinned the Ed25519 key only, so it is sent Ed25519 signatures alone.',
                           v['setup_again'][0].upper() + v['setup_again'][1:] + '.', host=v['host']))
        else:
            out.append(row(f'verifier:{v["kind"]}:{v["host"]}', 'Signatures', what, 'Ed25519 + ML-DSA-87', 'hybrid',
                           f'Pinned ML-DSA-87 key SHA-256 {v["mldsa_sha256"][:16]}…, mode {v["mode"]}.', host=v['host']))
    try:
        rec = sfnetwork.cached_directory(conn)
    except Exception:
        rec = None
    mech = 'Ed25519 + ML-DSA-87 (the deploy signing key and its twin)'
    if not rec:
        out.append(row('sfnet-directory', 'Signatures', 'SFNet signed directory', mech, 'hybrid', 'Not signed yet: signing it makes both signatures.'))
    elif rec.get('signer_mldsa87') and pqsign.BEGIN in str(rec.get('signature') or ''):
        seq = (rec.get('directory') or {}).get('seq')
        out.append(row('sfnet-directory', 'Signatures', 'SFNet signed directory', mech, 'hybrid',
                       f'The directory last signed (sequence {seq}) carries both signatures. A member without OpenSSL 3.5+ checks Ed25519 alone until it verifies an ML-DSA-87 signature (sticky pq_required) or is pinned required.'
                       + (' It carries relay paths: a member steers by them only once it has checked their ML-DSA-87 signature, and a directory with paths and no ML-DSA-87 signature is refused.' if (rec.get('directory') or {}).get('paths') else '')))
    else:
        out.append(row('sfnet-directory', 'Signatures', 'SFNet signed directory', 'Ed25519 alone', 'needs-action',
                       'The directory on record was signed before post-quantum signatures, with Ed25519 alone.',
                       'Sign the directory again (SFNet page): it then carries the ML-DSA-87 signature too.'))
    out.append(row('evidence-signatures', 'Signatures', 'Security evidence export', mech + ', namespace storageforge-evidence', 'hybrid',
                   'Every export is signed with both keys, and hands out both signer lines and the command that checks both '
                   '(python -m storageforge_index.pqsign verify-evidence). An export needs the deploy signing key, which is made when '
                   'deploy access is first set up on a host; its ML-DSA-87 twin is made on the first export if it is missing.'))
    try:
        agent_text = pqsign.read_signers(AGENT_RELEASE_SIGNERS)      # as the agent reads it: no newline translation
    except OSError:
        agent_text = None
    out.append(_release('release-signers-agent', 'Agent plugins and image: release signers', agent_text, AGENT_RELEASE_NAMESPACES, 'agent/release_signers',
                        'Not known to the app: agent/release_signers is compiled into the agent and is not in this installation. '
                        '`storageforge-agent anchors` on a host prints its release-mldsa87 lines.'))
    try:
        catalog_text = pqsign.read_signers(toolbox.RELEASE_SIGNERS)
    except OSError:
        catalog_text = None
    out.append(_release('release-signers-catalog', 'Toolbox catalog: release signers', catalog_text, (toolbox.NAMESPACE,), 'catalog/release_signers',
                        'catalog/release_signers is not in this installation.'))
    signers = os.environ.get(enclave_vm.SIGNERS_ENV) or None
    try:
        enclave_text = pqsign.read_signers(signers) if signers else None
    except OSError:
        enclave_text = None
    out.append(_release('release-signers-enclave', 'Key enclave image: release signers', enclave_text, (enclave_vm.SIGN_NAMESPACE,),
                        f'the {enclave_vm.SIGNERS_ENV} file (enclave/image/allowed_signers)',
                        f'{enclave_vm.SIGNERS_ENV} is not set, or names no readable file: the enclave image\'s signature is not checked.',
                        RELEASE_KEY_ACTION_CI))
    out.append(row('release-tags', 'Signatures', 'Release tags: what storageforge-update installs', 'SSH signature (Ed25519) on the git tag',
                   'classical-exception', RELEASE_TAGS_EXCEPTION))
    out += _scan_signing(conn)
    ops = int(_scalar(conn, 'SELECT count(*) FROM toolbox_signers', default=0))
    out.append(row('toolbox-operator-signers', 'Signatures', 'Toolbox: operator-signed catalog entries', 'SSHSIG (an operator\'s SSH key)', 'classical-no-pq',
                   f'An operator signs a custom entry on their own machine with ssh-keygen -Y sign, which has no post-quantum signature yet. {ops} operator key(s).'))
    out.append(row('upstream-signatures', 'Signatures', 'Packages and downloads from upstream', 'OpenPGP (Docker\'s and the distributions\' repository keys, '
                   'Falco\'s key), minisign Ed25519', 'classical-no-pq',
                   'The upstreams sign with these and publish no post-quantum signature yet. The controller checks what they publish, and pins '
                   'a SHA-256 beside it where it downloads a file itself.'))
    return out


def _scan_signing(conn) -> list[dict]:
    """Signed scan payloads (scansign.py): hybrid where the host's openssl can sign ML-DSA-87, and one row per pinned host."""
    from . import scansign
    try:
        pinned = scansign.pinned_list(conn)
    except Exception:
        pinned = []
    pq = [p for p in pinned if p['mldsa_fingerprint']]
    mech = 'SSHSIG (the host\'s scan-sign Ed25519 key, or its SSH host key) + ML-DSA-87 (scan-sign-mldsa87), SFSIG-MLDSA87 v1'
    out = [row('scan-signing', 'Signatures', 'Signed scan payloads', mech, 'hybrid',
               f'Each payload is signed on the host with ssh-keygen -Y sign and, where its openssl is 3.5 or later, with ML-DSA-87 too '
               f'(openssl pkeyutl); once a host\'s ML-DSA-87 key is pinned both are required. {len(pinned)} host signer(s) pinned, '
               f'{len(pq)} with ML-DSA-87.')]
    for p in pinned:
        where = p['address'].rsplit(':', 1)[0] if p['address'].count(':') == 1 else p['address']
        what = f'host {p["address"]}: signed scan payloads'
        if p['mldsa_fingerprint']:
            out.append(row(f'scan-signing:{p["address"]}', 'Signatures', what, f'SSHSIG ({p["key_type"]}) + ML-DSA-87', 'hybrid',
                           f'Pinned ML-DSA-87 key {p["mldsa_fingerprint"]}: a payload without its signature is refused.', host=where))
        else:
            out.append(row(f'scan-signing:{p["address"]}', 'Signatures', what, f'SSHSIG alone ({p["key_type"]})', 'needs-action',
                           'It signs its scans with its SSH key alone: ' + (p['mldsa_note'] or 'it was set up before post-quantum scan signatures') + '.',
                           SCAN_SIGNING_ACTION, host=where))
    return out


# ── 3. SSH ──────────────────────────────────────────────────────────
def _ssh(conn, seen=None) -> list[dict]:
    """seen: what an account may see of pqpolicy.overview (routes_pq.visible), for a web request; None, all of it."""
    from . import pqpolicy, security
    out = []
    o = pqpolicy.overview(conn)
    o = seen(o) if seen else o
    if o['policy'] == 'strict':
        out.append(row('ssh-kex-policy', 'SSH', 'SSH key exchange policy', 'strict: ' + ', '.join(pqpolicy.PQ_KEX), 'hybrid',
                       f'Post-quantum key exchange only, except to a host or device with an unexpired exception ({HYBRID_SSH_NOTE}).'))
    else:
        out.append(row('ssh-kex-policy', 'SSH', 'SSH key exchange policy', 'prefer: post-quantum first, then classical', 'needs-action',
                       'Classical key exchange is allowed to every host that offers nothing else, and flagged.',
                       'Set the policy to strict (Admin → SSH key exchange, or storageforge-index crypto ssh-policy strict), with an exception for each '
                       'machine that cannot offer post-quantum key exchange yet.'))
    out.append(row('ssh-kex-rclone', 'SSH', 'rclone sftp', 'rclone serve sftp: mlkem768x25519-sha256 with classical beside it', 'classical-no-pq',
                   'rclone has its own SSH client, which the policy reaches through key_exchange: the client of an rclone share served as sftp '
                   'takes the post-quantum names under strict (a client whose rclone is before 1.61, which ignores key_exchange, or has no post-quantum '
                   'name is refused at deploy), and the plan check of an '
                   'rclone mount to a remote of your own is critical under strict when its key_exchange is not post-quantum only. rclone serve '
                   'sftp itself has no option to limit what it offers: anything outside the controller can still connect to it with classical key '
                   'exchange, diffie-hellman-group14-sha1 included, so the share\'s clients field should name the controller\'s clients alone '
                   '(it opens the port to them only).'))
    mine = o['controller']['pq']
    if mine:
        out.append(row('ssh-kex-controller', 'SSH', 'This controller\'s ssh', ', '.join(mine), 'hybrid', 'The key exchange the ssh the controller starts here knows.'))
    elif why := o['controller'].get('error'):
        out.append(row('ssh-kex-controller', 'SSH', 'This controller\'s ssh', 'could not run ssh -Q kex', 'needs-action',
                       f'The controller could not run `ssh -Q kex` here ({why}), so it cannot tell which key exchange its OpenSSH offers: no SSH '
                       'connection is made until it can, and it is asked again in a few seconds.',
                       'Check that the OpenSSH client here runs (`ssh -Q kex`), as the user the controller runs as.'))
    else:
        out.append(row('ssh-kex-controller', 'SSH', 'This controller\'s ssh', 'no post-quantum key exchange', 'needs-action',
                       'The ssh here knows no post-quantum key exchange, so under the strict policy it reaches nothing.',
                       'Upgrade OpenSSH here: the controller ' + pqpolicy.CONTROLLER_REMEDY + '.'))
    out.extend(_remote_tunnel(conn))
    for ex in o['exceptions']:
        if ex['expired']:
            continue
        who = ex['subject_type']
        shared = (f' Its address is shared with {", ".join(ex["shared_with"])}, which has no exception: a script that reaches it by that '
                  'address alone (a restore test\'s repository, an rclone remote, a --host run, a git sync remote or a change plan\'s send) '
                  'stays post-quantum only. A job, move plan, task or share names the host, and uses the exception.' if ex.get('shared_with') else '')
        granted = f'Granted by {ex["granted_by"]} on {_day(ex["granted_at"])}, until {_day(ex["expires_at"]) or "no expiry"}: {ex["reason"]}'
        if ex.get('no_effect'):     # stored as typed before addresses had one form: it allows nothing, and must not look as if it did
            why, action = ex['advice']
            # where a known machine is reached at its one form, the row goes with that machine too, so the web hides it as it hides the machine
            there = [x.split(' ', 1) for x in ex.get('reached') or []]
            hosts, devices = [n for t, n in there if t == 'host'], [n for t, n in there if t == 'device']
            out.append(row(f'ssh-kex-exception:{who}:{ex["subject"]}', 'SSH', f'{who} {ex["subject"]}: key exchange exception', 'none (no effect)',
                           'needs-action', f'{granted} {why}', action, **{who: ex['subject']},
                           host=hosts[0] if len(hosts) == 1 else None, hosts=hosts if len(hosts) > 1 else None, device=devices[0] if devices else None))
            continue
        # an address exception's row stays the address's, where machines are reached too (beside_note names only those the reader may see)
        first = ' It becomes the host\'s at its first scan.' if who == 'address' and not any(x.startswith('host ') for x in ex.get('beside') or []) else ''
        out.append(row(f'ssh-kex-exception:{ex["subject_type"]}:{ex["subject"]}', 'SSH',
                       f'{who} {ex["subject"]}: key exchange exception' + (' (a host not scanned yet)' if who == 'address' else ''),
                       'classical after post-quantum', 'classical-exception',
                       granted + first + (f' {ex["beside_note"]}' if ex.get('beside_note') else '') + shared,
                       **{who: ex['subject']}))       # host, device, or address: what the web's filter reads
    remedy = pqpolicy.REMEDY
    for st in o['subjects']:
        t, name = st['subject_type'], st['subject']
        where = {t: name}
        item = f'{t} {name}: SSH key exchange'
        offer = st.get('offer') or {}
        if st['status'] == 'pq':
            out.append(row(f'ssh-kex:{t}:{name}', 'SSH', item, st['kex'], 'hybrid', f'Probed {_day(offer.get("probed_at"))}: it offers {", ".join(offer.get("pq") or [])}.', **where))
        elif st['status'] == 'exception':
            ex = st['exception']
            out.append(row(f'ssh-kex:{t}:{name}', 'SSH', item, st['kex'], 'classical-exception',
                           f'Classical only. Exception by {ex["granted_by"]} on {_day(ex["granted_at"])}, until {_day(ex["expires_at"]) or "no expiry"}: {ex["reason"]}', **where))
        elif st['status'] in ('refused', 'classical'):
            why = ('Classical only, and the strict policy refuses it with no exception: the controller does not reach it over SSH.' if st['status'] == 'refused' else
                   f'Classical only ({st["kex"]}): the prefer policy lets it through, flagged.')
            out.append(row(f'ssh-kex:{t}:{name}', 'SSH', item, ', '.join((offer.get('classical') or [])[:3]), 'needs-action', why,
                           f'{remedy} Or grant it an exception with a reason.', **where))
        else:
            err = offer.get('error')
            out.append(row(f'ssh-kex:{t}:{name}', 'SSH', item, 'not known', 'needs-action',
                           'Not probed yet.' if not err else f'The last probe failed: {err}',
                           f'Probe it: Check now on its {"page" if t == "host" else "card"}, or storageforge-index crypto probe {name}{" --device" if t == "device" else ""}.', **where))
        if t == 'host':
            verdict, why = security.ssh_pq_kex(conn, name)
            if verdict == 'fail':
                out.append(row(f'sshd:{name}', 'SSH', f'host {name}: its sshd', 'classical still offered', 'needs-action', why[0].upper() + why[1:] + '.',
                               'Stage the ssh-pq-kex step on it (upgrade OpenSSH first where it has no post-quantum key exchange).', host=name))
    out += _installed(conn)
    no_pq = 'OpenSSH has no post-quantum signature algorithm yet, so every SSH key and certificate signs classically. The key exchange above is what protects recorded sessions.'
    keys = _counts(conn, "SELECT key_type, count(*) FROM ssh_keys WHERE key_type <> 'mldsa87' GROUP BY key_type")
    out.append(row('ssh-user-keys', 'SSH', 'SSH keys in the vault', 'Ed25519, RSA, ECDSA', 'classical-no-pq', f'{_plural(keys)}. {no_pq}'))
    confirmed = int(_scalar(conn, 'SELECT count(*) FROM host_key_confirmations', default=0))
    out.append(row('ssh-host-keys', 'SSH', 'SSH host keys', 'Ed25519, ECDSA, RSA (what each server has)', 'classical-no-pq',
                   f'{confirmed} host key(s) confirmed by a person. {no_pq}', detail_unseen=no_pq))     # a key is a server's: a count of them
    certs = _counts(conn, 'SELECT kind, count(*) FROM ssh_certificates WHERE revoked_at IS NULL AND expires_at > :n GROUP BY kind', {'n': int(time.time())})
    from .sshcerts import CA_KEY
    ca = 'a CA key' if _scalar(conn, 'SELECT 1 FROM ssh_keys WHERE name = :n', {'n': CA_KEY}) else 'no CA key yet'
    out.append(row('ssh-ca', 'SSH', 'SSH certificate authority', 'Ed25519 (storageforge-ssh-ca)', 'classical-no-pq',
                   f'{ca}; valid certificates: {_plural({k + " certificate(s)": n for k, n in certs.items()})}. {no_pq}',
                   detail_unseen=f'{ca[0].upper()}{ca[1:]}. {no_pq}'))      # a host certificate is a host's
    return out


TUNNEL_PORT = 2222            # docker/tunnel/sshd_config's Port: the tunnel shares the server's network, so it is on this loopback
TUNNEL_PROBE_TIMEOUT = 2.0    # the inventory waits no longer than this for it
TUNNEL_PROBE_TTL = 300        # seconds an answer is kept, so reading the inventory again costs nothing
TUNNEL_REBUILD = ('Rebuild the tunnel image from this release and recreate it, with its overlay and every other one you use: '
                  'docker compose -f docker-compose.yml -f docker-compose.remote.yml up -d --build')
_tunnel_seen: dict = {'at': None, 'got': None}


def _tunnel_offer() -> dict | None:
    """What the running tunnel sshd offers (pqpolicy.probe of 127.0.0.1:TUNNEL_PORT), kept TUNNEL_PROBE_TTL seconds; None when the
    tunnel is not in use here (no STORAGEFORGE_TUNNEL_KEYS: the stack runs without docker-compose.remote.yml)."""
    from . import pqpolicy
    if not os.environ.get('STORAGEFORGE_TUNNEL_KEYS'):
        return None
    now = time.monotonic()
    if _tunnel_seen['at'] is None or now - _tunnel_seen['at'] > TUNNEL_PROBE_TTL:
        _tunnel_seen.update(at=now, got=pqpolicy.probe('127.0.0.1', TUNNEL_PORT, TUNNEL_PROBE_TIMEOUT))
    return _tunnel_seen['got']


def _remote_tunnel(conn) -> list[dict]:
    """The remote nodes' tunnel: its sshd takes post-quantum key exchange only, and a node installed before that is listed. Where the
    tunnel is in use, what the running sshd offers is read too: an image built before its KexAlgorithms line still takes classical
    key exchange from every node."""
    from . import pqpolicy, remotes
    try:
        nodes = conn.dicts('SELECT node_id AS id, name, expires_at, adopted_at, script_version FROM remote_nodes WHERE revoked_at IS NULL ORDER BY node_id')
    except Exception:
        nodes = []
    old = [(n, why) for n in nodes if (why := remotes.reinstall(n))]
    # no count of the nodes here: this row has no machine on it and is shown to every security.view account, and the nodes are hosts,
    # shown only with hosts.view (each node installed before has its own row, which the web filters)
    said = ('The tunnel sshd remote nodes dial takes post-quantum key exchange only, with no exception: both ends are the controller\'s. '
            'A remote node installed with a script from before that has a row of its own.')
    got = _tunnel_offer()
    classical = [k for k in (got or {}).get('offered') or [] if k not in pqpolicy.PQ_KEX and not pqpolicy.PSEUDO_KEX.match(k)]
    if got and classical:
        out = [row('remote-tunnel', 'SSH', 'Remote nodes\' tunnel', ('classical too: ' if got['pq'] else 'classical only: ') + ', '.join(classical[:4]),
                   'needs-action', f'The running tunnel sshd offers {", ".join(got["offered"][:8])}: its image was built before the tunnel took '
                   'post-quantum key exchange only, so every remote node may still reach it with classical key exchange.', TUNNEL_REBUILD)]
    else:
        seen = ('' if got is None else f' The running tunnel offers {", ".join(got["pq"])}.' if got['pq'] and not got['error'] else
                f' The running tunnel could not be read just now ({got["error"] or "it offered no key exchange"}): this is what its image is built to take.')
        out = [row('remote-tunnel', 'SSH', 'Remote nodes\' tunnel', ', '.join(pqpolicy.PQ_KEX), 'hybrid', said + seen)]
    for n, why in old:
        out.append(row(f'remote-tunnel:{n["name"]}', 'SSH', f'remote node {n["name"]}: tunnel', 'install script from before post-quantum key exchange',
                       'needs-action', why, remotes.REINSTALL[0].upper() + remotes.REINSTALL[1:] + ': Deploy → Remote nodes.', host=n['name']))
    return out


def device_at(conn, g: dict) -> str | None:
    """The device a pqallow destination names, if any: recorded as one, or a word (a name or an address) that is a device's, so that
    the row goes with devices.view too (and acknowledging it takes devices.view: routes_pq). A device removed since is still named as one
    by what was recorded. g is one of pqallow.by_destination's entries, or {'destination': name, 'artifacts': []}."""
    from . import pqpolicy
    d = g['destination']
    if d == '*':
        return None
    if any(t == 'device' and n == d for a in g['artifacts'] for t, n, *_ in a.get('destinations') or []):
        return d
    return next((n for t, n in pqpolicy.subjects_of(conn, d) if t == 'device'), None)


def _installed(conn) -> list[dict]:
    """What scripts installed on hosts still allow of classical key exchange with no allowance behind it now (pqallow), what an earlier
    version installed before the policy (pqallow.legacy), and the jobs whose conf is from before the policy (jobs.stale_confs). Each row is
    about one host (host=), and a stale or legacy one carries ack: what Acknowledge sends (POST /api/crypto/ssh/acknowledge)."""
    from . import jobs, pqallow
    out = []
    ack = ('Or, once you have checked the host and what is there no longer allows it (removed, or replaced by hand), acknowledge it: '
           'Acknowledge on this row, or storageforge-index crypto acknowledge {host} {how}.')
    for g in pqallow.by_destination(conn):
        title, text = pqallow.say(g)
        dest = 'every host' if g['destination'] == '*' else g['destination']
        r = row(f'ssh-kex-installed:{g["host"]}:{g["destination"]}', 'SSH', f'host {g["host"]}: installed scripts to {dest}',
                'classical after post-quantum', 'needs-action', title[0].upper() + title[1:] + '. ' + text,
                'Deploy each of them again: the job\'s plan, the task, the share, the schedule or the change plan; a move plan: run its new script '
                'with --install there. Or grant the destination an exception again, if it should go on. '
                + ack.format(host=shlex.quote(g['host']), how=f'--destination {shlex.quote(g["destination"])}'), host=g['host'],
                device=device_at(conn, g))
        r['ack'] = {'host': g['host'], 'destination': g['destination']}
        out.append(r)
    for g in pqallow.legacy_by_host(conn):
        title, text = pqallow.say_legacy(g)
        r = row(f'ssh-kex-legacy:{g["host"]}', 'SSH', f'host {g["host"]}: scripts installed by an earlier version',
                "OpenSSH's default key exchange, classical included", 'needs-action', title[0].upper() + title[1:] + '. ' + text,
                'Deploy each of them again: the job\'s plan, the send, the task, the share or the schedule. A move plan: if '
                'its script was run here with --install, run its new script with --install on this host, which replaces the units the controller '
                'wrote; one deployed as jobs installed no units of its own; then acknowledge it. A change plan: apply a change plan on this '
                'host that writes each restore test this row names again, or runs it with Run it again set to none; otherwise remove that '
                'timer by hand (systemctl disable --now), then acknowledge; one whose restore tests are not known clears only by an '
                'acknowledgment, once its timers are removed by hand. '
                + ack.format(host=shlex.quote(g['host']), how='--legacy'), host=g['host'])
        r['ack'] = {'host': g['host'], 'legacy': True}
        out.append(r)
    by_runner: dict[tuple, list] = {}
    for j in jobs.stale_confs(conn):
        by_runner.setdefault((j['runner'], j['old_script'], j.get('acknowledged', False)), []).append(j)
    for (runner, old_script, acked), js in sorted(by_runner.items(), key=lambda kv: (kv[0][0] or '', kv[0][1])):
        names = ', '.join(j['id'] for j in js[:8]) + (' …' if len(js) > 8 else '')
        if old_script:
            out.append(row(f'ssh-kex-old-script:{runner}', 'SSH', f'host {runner}: jobs run by an earlier storageforge-job',
                           "OpenSSH's default key exchange, classical included", 'needs-action',
                           f'{len(js)} job(s) on {runner} were deployed before the post-quantum policy: {names}. No plan has written the new '
                           'storageforge-job there since, so the one an earlier version installed runs them, and its ssh takes OpenSSH\'s '
                           'default key exchange, which falls back to classical with a server that offers nothing else.',
                           'Deploy their plans again: the new storageforge-job then runs them with the key exchange decided for each host.',
                           host=runner))
        else:
            out.append(row(f'ssh-kex-old-confs:{runner}', 'SSH', f'host {runner}: job confs from before the key exchange policy',
                           'post-quantum only (strict)', 'needs-action',
                           f'{len(js)} job(s) on {runner} were deployed before the post-quantum policy, and their confs say nothing of key '
                           f'exchange: {names}. '
                           + ('No plan has written the new storageforge-job there since: the earlier one\'s marker was acknowledged as checked '
                              'instead. The new storageforge-job runs these confs post-quantum only (strict) and its run log says so; the one '
                              'an earlier version installed would take OpenSSH\'s default key exchange, classical included, so check which '
                              'one is there.' if acked else
                              'A later plan wrote the new storageforge-job there but could not write these confs again, so it runs them '
                              'post-quantum only (strict), whatever an exception or the prefer policy says, and its run log says so.'),
                           'Deploy their plans again, so each conf carries the key exchange decided for its hosts.', host=runner))
    return out


# ── 4. TLS ──────────────────────────────────────────────────────────
def _tls_status(group: str | None, kind: str) -> str:
    if kind == 'post-quantum':
        return 'pq' if group in PURE_PQ_TLS else 'hybrid'
    return 'needs-action'


def _tls(conn, request_tls: dict | None) -> list[dict]:
    from . import pqtls
    try:
        hosts = pqtls.hosts(conn)
    except Exception:
        hosts = []
    classical = [h for h in hosts if h['kind'] == 'classical']
    session_classical = bool(request_tls and request_tls.get('kind') == 'classical')
    groups = 'X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768'
    if classical or session_classical:
        out = [row('tls-proxy', 'TLS', 'The proxy (https)', f'{groups}, then X25519, secp384r1, secp256r1', 'needs-action',
                   'Connections came in with a classical group alone, so the proxy runs nginx.conf: post-quantum first (a client that offers a '
                   'hybrid gets it), then X25519 and the NIST curves for a client without ML-KEM.',
                   'Upgrade the hosts below whose reports are classical; then set STORAGEFORGE_PROXY_CONF=nginx-pq-only.conf and recreate the proxy.')]
    elif not pqtls.headers_trusted():
        # nothing classical seen, because nothing can be seen: no session's or host report's group reaches the app
        out = [row('tls-proxy', 'TLS', 'The proxy (https)', 'not known', 'needs-action',
                   'The app does not believe the proxy\'s TLS headers here (STORAGEFORGE_PROXY_TLS_HEADERS=1, STORAGEFORGE_PROXY_HOST and '
                   'STORAGEFORGE_PROXY_HOPS=1 are not all set), so the groups of sessions and of host reports are not visible: an empty list '
                   'of classical hosts proves nothing, and the proxy may take X25519 alone (an nginx on OpenSSL before 3.5 offers nothing else).',
                   'Make the proxy set X-SF-TLS-Group and X-SF-TLS-Protocol (the proxy_set_header lines in docs/operations.md "Post-quantum TLS") '
                   'and set STORAGEFORGE_PROXY_TLS_HEADERS=1, STORAGEFORGE_PROXY_HOST and STORAGEFORGE_PROXY_HOPS=1; or check each client with '
                   '`openssl s_client -groups X25519MLKEM768` before switching to nginx-pq-only.conf.')]
    else:
        out = [row('tls-proxy', 'TLS', 'The proxy (https)', groups, 'hybrid',
                   'No host report and no session seen through the proxy came in with a classical group alone; every classical one is listed '
                   'here. Which proxy, and which file, runs is not known to the app: the stack\'s nginx.conf (the default) offers the hybrids '
                   'first and still takes X25519, secp384r1 or secp256r1 alone from a client without ML-KEM, nginx-pq-only.conf '
                   '(STORAGEFORGE_PROXY_CONF) refuses it.')]
    if request_tls is not None:
        kind = request_tls.get('kind')
        if kind == 'unknown':
            out.append(row('tls-session', 'TLS', 'This session', 'not known', 'needs-action', request_tls.get('text') or 'not known',
                           'Reach this server through its proxy (https), not through the tailnet: only a proxy that sets the TLS headers itself '
                           '(STORAGEFORGE_PROXY_TLS_HEADERS, docs/operations.md "Post-quantum TLS") says which key exchange a connection used.'))
        else:
            out.append(row('tls-session', 'TLS', 'This session', request_tls.get('group') or '', _tls_status(request_tls.get('group'), kind), request_tls.get('text') or '',
                           'Use a browser with ML-KEM (Chrome and Edge 131+, Firefox 132+, Safari 26+).' if kind == 'classical' else ''))
    for h in hosts:
        status = _tls_status(h['group'], h['kind'])
        why = {'classical': f'Its last {h["endpoint"]} report came with {h["group"]}: the host\'s OpenSSL is older than 3.5'
                            + ('.' if h['group'] == 'X25519' else ', or in FIPS mode, which has no X25519.'),
               'unknown': f'Its last {h["endpoint"]} report came with {h["group"] or "an unnamed group"}, which the controller does not know.'}.get(
            h['kind'], f'Its last {h["endpoint"]} report came with {h["group"]}.')
        out.append(row(f'tls:{h["host"]}', 'TLS', f'host {h["host"]}: reports', h['group'] or 'not known', status, f'{why} Seen {_day(h["seen_at"])}.',
                       'Upgrade OpenSSL (and curl) on the host to 3.5 or later.' if status == 'needs-action' else '', host=h['host']))
    out += _tls_clients(conn)
    out.append(row('tls-certificates', 'TLS', 'Browser-facing certificates', 'ECDSA P-256 (signed by the web authority; self-signed on an install from before it) or your own certificate', 'classical-no-pq',
                   'No browser accepts a post-quantum certificate yet. The key exchange above is what protects recorded traffic.'))
    out.append(row('web-authority', 'TLS', 'The web authority and the web certificate', 'ECDSA P-256 (web authority and the web certificate)',
                   'classical-exception', 'Browsers accept no post-quantum certificates; name-constrained to this server\'s names; recorded 2026-12-14 by the owner\'s design.'))
    out.append(row('tls-share-rclone', 'TLS', 'rclone serve / S3 / WebDAV share TLS',
                   'Go crypto/tls (X25519MLKEM768 from Go 1.24+, draft X25519Kyber768Draft00 on Go 1.23, classical X25519 before Go 1.24)',
                   'classical-no-pq',
                   'Host-to-host TLS for rclone serve (webdav, s3, http), S3 and WebDAV shares. Both ends run the host\'s rclone binary: '
                   'hybrid X25519MLKEM768 is negotiated by default only when both server and client rclone are built with Go 1.24 or later; '
                   'older distribution packages negotiate classical X25519 (or draft X25519Kyber768Draft00 between two Go 1.23 builds). '
                   'Check `rclone version` (`go/version`) on each host.'))
    return out


def _tls_clients(conn) -> list[dict]:
    """The controller's own TLS clients (tlspeers.py): what it offers, then each endpoint in use, by what it was seen or checked to take."""
    from . import tlspeers
    try:
        tlspeers.flush(conn)
    except Exception:
        pass
    peers = tlspeers.listing(conn)
    what = {'api-connection': 'API connection', 'webhook': 'alert webhook', 'self-update': 'release check'}
    for p in peers:     # a name that now answers an address the alerts refuse was not checked, whatever was met before
        p['state'] = None if (p.get('note') or '').startswith('not an allowed destination') else p['hybrid']
    classical = [p for p in peers if p['state'] == 0]
    out = [row('tls-clients', 'TLS', 'The controller\'s own TLS clients (API connections, alert webhooks, the release check)',
               f'{", ".join(tlspeers.HYBRIDS)} offered first, then X25519, secp384r1, secp256r1', 'classical-no-pq' if classical else 'hybrid',
               'The other end is someone else\'s server: the controller offers the hybrid groups first and takes what the server has, '
               f'and lists each endpoint below. {len(peers)} in use: {sum(1 for p in peers if p["state"] == 1)} take a hybrid group, '
               f'{len(classical)} do not, {sum(1 for p in peers if p["state"] is None)} not checked yet.')]
    for p in peers:
        item = f'{what.get(p["what"], p["what"])} {p["label"]}'
        # what a real connection reported, and apart from it what the check (the openssl command, with the controller's offer) met
        seen = f'Last connection {p["protocol"] or "TLS"}{", " + p["group"] if p["group"] else ""} ({_day(p["seen_at"])}).' if p['seen_at'] else ''
        note = p.get('note') or ''
        # a last check that did not answer keeps the earlier one's answer, and the note what that check met and when
        last, day, earlier = tlspeers.split_note(note)
        checked = (f'{last[:1].upper()}{last[1:]}.' if last.startswith('checked') else f'The last check: {last}.') if last else ''
        if earlier:
            checked += f' The one before it ({day}) was {earlier}.'
        # the latest connection's own report (its group, or TLS 1.2) set hybrid, or else the check did (tlspeers.flush): the
        # mechanism and the reason come from the one that set it, never a classical row named by a hybrid group the check met
        own = tlspeers._hybrid_of(p['protocol'], p['group']) is not None
        # an answer the last check did not give is said to be the earlier check's, not the connections' nor the last check's
        kept = (f'An earlier check with the controller\'s offer met {p.get("checked_group") or "{}"} at {p["address"]}, and that answer stands: '
                'the last check did not finish.') if earlier and not own else ''
        if note.startswith('not an allowed destination'):
            out.append(row(f'tls-peer:{p["peer"]}', 'TLS', item, 'not checked', 'needs-action',
                           f'{p["address"]} was not checked: {note}. {seen}'.strip(),
                           'Its name now answers an address the alerts refuse (loopback, link-local, multicast or reserved): check that the '
                           'alert channel\'s URL (the Deploy panel\'s settings) or STORAGEFORGE_UPDATE_URL still names the server you meant, and change it if not.'))
        elif p['hybrid'] == 1:
            out.append(row(f'tls-peer:{p["peer"]}', 'TLS', item, p['group'] or p.get('checked_group') or 'a hybrid group',
                           'pq' if (p['group'] or p.get('checked_group')) in PURE_PQ_TLS else 'hybrid',
                           ' '.join(filter(None, (kept.format('a hybrid group') or f'{p["address"]} takes a hybrid key exchange.', seen, checked)))))
        elif p['hybrid'] == 0:
            why = f' {p["protocol"]} carries no hybrid group.' if own and p['protocol'] and p['protocol'] != 'TLSv1.3' else ''
            mech = (p['group'] or p['protocol']) if own else p.get('checked_group')
            out.append(row(f'tls-peer:{p["peer"]}', 'TLS', item, mech or 'classical', 'classical-no-pq',
                           ' '.join(filter(None, (kept.format('a classical key exchange')
                                                  or f'The controller\'s connections to {p["address"]} use a classical key exchange.{why}', seen, checked))),
                           'Upgrade the other end\'s TLS (OpenSSL 3.5 or later, or a TLS library with ML-KEM), and have it prefer the hybrid groups; '
                           'it is checked again daily.'))
        else:
            out.append(row(f'tls-peer:{p["peer"]}', 'TLS', item, 'not checked', 'needs-action',
                           f'Whether {p["address"]} takes a hybrid group is not known yet: {note or "not checked"}. {seen}'.strip(),
                           'It is checked when the connection is saved or read, and daily; make sure the controller can reach it.'))
    return out


# ── 5. WireGuard ────────────────────────────────────────────────────
RELINK = ('Install the controller\'s link again (storageforge-index sfnet link, as root, then restart storageforge-sfnet-link; '
          'in Docker, recreate the sfnet service with the stack, docker-compose.sfnet.yml included), '
          'then save the SFNet plan, deploy it to every member and apply the controller.')


def _wireguard(conn) -> list[dict]:
    from . import sfcontroller, sfnet, sfnetdevices, sfnetwork, tbadapters
    out = []
    try:
        network = sfnetwork.load(conn)
        pairs = sfnetwork.psk_pairs(conn, network) if network else []
        old_link = bool(network and network.get('controller') == sfcontroller.NAME and sfcontroller.report()['old'])
    except Exception:
        network, pairs, old_link = None, [], False
    mech = 'X25519 + a preshared key (WireGuard PSK, 256 bits)'
    every, pairs = pairs, [p for p in pairs if not any(sfnet.is_device(h) for h in p['hosts'])]      # an operator device's pairs: sfnetdevices' rows
    missing = [p for p in pairs if not p['ok']]
    waiting = sum(1 for p in missing if p.get('pending'))
    out.append(row('wireguard-sfnet', 'WireGuard', 'SFNet tunnels', mech, 'hybrid',
                   'No SFNet network.' if network is None else f'{len(pairs)} pair(s) of peers: {len(pairs) - len(missing)} with their key, {len(missing)} without'
                   + (f' ({waiting} of them with a key not yet confirmed).' if waiting else '.')))
    for p in pairs:
        a, b = p['hosts']
        if p['ok']:
            out.append(row(f'sfnet-pair:{a}|{b}', 'WireGuard', f'SFNet {a} ↔ {b}', mech, 'hybrid', f'Both ends hold the pair\'s key ({p["secret"]}).', peer=f'{a} ↔ {b}', hosts=[a, b]))
        else:
            lacking = [h for h, on in p['ends'].items() if on is not True]
            # the controller's end is proved only by a link of this release, which names the key it gave: an older one never will
            relink = old_link and sfcontroller.NAME in lacking
            if p.get('pending'):        # a key on each end, the current one not yet proved: so every pair reads after the upgrade
                out.append(row(f'sfnet-pair:{a}|{b}', 'WireGuard', f'SFNet {a} ↔ {b}', mech, 'needs-action',
                               f'A preshared key is on each end, not yet confirmed as the pair\'s current one ({p["secret"]}) on {", ".join(lacking)}: '
                               'no apply has said wg took it, so it may be an old key.' + (' The controller\'s link is from an earlier release, which never says.' if relink else ''),
                               (RELINK if relink else 'Save the SFNet plan, deploy it to every member, then apply the controller.'), peer=f'{a} ↔ {b}', hosts=[a, b]))
                continue
            why = 'No key made for this pair yet.' if not p['secret'] else f'Not shown on {", ".join(lacking)} yet.'
            out.append(row(f'sfnet-pair:{a}|{b}', 'WireGuard', f'SFNet {a} ↔ {b}', 'X25519 alone', 'needs-action', why + ' Its handshake is X25519 alone.',
                           (RELINK if relink else 'Run the SFNet plan with the vault unlocked, deploy it, then apply the controller.'), peer=f'{a} ↔ {b}', hosts=[a, b]))
    try:
        relaying = bool(network and sfnetwork.relaying(network))
    except Exception:
        relaying = False
    if relaying:
        out.append(row('sfnet-relays', 'WireGuard', 'SFNet relays', 'none of their own: a pair\'s WireGuard datagrams passed on as they are', 'hybrid',
                       'A relay member runs socat for each pair it carries, or for a pair with both ends behind NAT the learning relay '
                       '(storageforge-learn), which tells the two ends apart by the mac1 of their handshakes: a BLAKE2s MAC keyed with the '
                       'recipient\'s public key, so it proves only that the sender knows that key, and authenticates no one and nothing. Either '
                       'way the relay holds no key, cannot read or change what it passes on, and the pair\'s own handshake (X25519 with the '
                       'pair\'s preshared key) is what protects it. Which relay a pair takes comes from the signed paths (Ed25519 and ML-DSA-87).'))
    try:
        out += sfnetdevices.inventory_rows(conn, every)
    except Exception:
        out.append(row('sfnet-operator-devices', 'WireGuard', 'Operator devices on the storage network', 'not known', 'needs-action', 'Could not be read.'))
    try:
        from . import mgmtgw
        out += mgmtgw.inventory_rows(conn)
    except Exception:
        out.append(row('sfnet-mgmt-gateways', 'WireGuard', 'Management gateways of the storage network', 'not known', 'needs-action', 'Could not be read.'))
    try:
        peers = tbadapters.wg_peers(conn)
    except Exception:
        peers = []
    known = [p for p in peers if p['psk'] is not None]
    out.append(row('wireguard-peers', 'WireGuard', 'Other WireGuard peers (Toolbox)', mech, 'hybrid',
                   f'{len(peers)} peer(s) in the hosts\' readings: {sum(1 for p in known if p["psk"])} with a preshared key, '
                   f'{sum(1 for p in known if not p["psk"])} without, {len(peers) - len(known)} not recorded (read before preshared keys were).'))
    for p in known:
        item = f'host {p["host"]}: {p["iface"]} peer {p["peer"][:12]}…'
        if p['psk']:
            out.append(row(f'wg-peer:{p["host"]}:{p["iface"]}:{p["peer"]}', 'WireGuard', item, mech, 'hybrid', 'A preshared key is on the peer.', host=p['host'], peer=p['peer']))
        else:
            out.append(row(f'wg-peer:{p["host"]}:{p["iface"]}:{p["peer"]}', 'WireGuard', item, 'X25519 alone', 'needs-action', 'No preshared key on the peer.',
                           'Add the peer again with a preshared key (Toolbox → WireGuard → Add peer, preshared key: generate) and put it in the device\'s configuration.',
                           host=p['host'], peer=p['peer']))
    for p in _device_peers(conn):
        item = f'device {p["device"]}: {p["iface"]} peer {p["peer"][:12]}…'
        rid = f'device-wg-peer:{p["device"]}:{p["iface"]}:{p["peer"]}'
        if p['psk']:
            out.append(row(rid, 'WireGuard', item, mech, 'hybrid', f'Applied with a preshared key from the vault (change {p["change"]}).', device=p['device'], peer=p['peer']))
        else:
            out.append(row(rid, 'WireGuard', item, 'X25519 alone', 'needs-action', f'Applied with no preshared key (change {p["change"]}): its handshake is X25519 alone.',
                           'Add the peer again from WinBox → New WireGuard Peer with preshared key: generate, apply it, and put the key in the peer device\'s configuration.',
                           device=p['device'], peer=p['peer']))
    return out


_DEVICE_PEER = re.compile(r'^/interface wireguard peers add (.*)$')


def _device_peers(conn) -> list[dict]:
    """WireGuard peers StorageForge applied to network devices (WinBox), from the changes it applied: the devices' readings do not
    list peers, so this is where they are recorded. The last change of each peer wins."""
    try:
        rows_ = conn.all("SELECT change_id, device, dsl FROM network_changes WHERE status IN ('confirmed', 'unconfirmed') ORDER BY change_id")
    except Exception:
        return []
    found: dict = {}
    for cid, device, dsl in rows_:
        try:
            stmts = json.loads(dsl) if isinstance(dsl, str) else (dsl or [])
        except ValueError:
            continue
        for text in stmts if isinstance(stmts, list) else []:
            m = _DEVICE_PEER.match(str(text))
            if not m:
                continue
            attrs = dict(re.findall(r'([A-Za-z.][\w.-]*)=(?:"[^"]*"|(\S*))', m[1]))
            if attrs.get('public-key') and attrs.get('interface'):
                found[(device, attrs['interface'], attrs['public-key'])] = {'device': device, 'iface': attrs['interface'], 'peer': attrs['public-key'],
                                                                             'psk': 'preshared-key' in attrs, 'change': cid}
    return list(found.values())


# ── 6. every other public-key primitive ─────────────────────────────
def _other(conn) -> list[dict]:
    from . import overlaykeys
    tokens = int(_scalar(conn, 'SELECT count(*) FROM security_webauthn', default=0))
    known_cas = overlaykeys.cas(conn) or {}
    cas = len(known_cas)
    rotating = sum(1 for r in known_cas.values() if isinstance(r, dict) and r.get('next'))
    if not cas:
        cas = int(_scalar(conn, 'SELECT count(*) FROM ssh_keys WHERE name LIKE :p AND name NOT LIKE :n',
                          {'p': overlaykeys.key_name('%'), 'n': '%.next'}, default=0))
    rot_note = f', {rotating} rotating' if rotating else ''
    return [
        row('webauthn', 'Accounts', 'Hardware keys (WebAuthn, FIDO2)', 'ES256: ECDSA on P-256', 'classical-no-pq',
            f'Authenticators sign with ES256 or EdDSA, and there is no post-quantum authenticator yet. {tokens} key(s) enrolled.'),
        row('authelia-hop', 'Accounts', 'The proxy to the sign-in service, and its codes to the app', 'TLS 1.3, hybrid key exchange; internal ECDSA P-256 certificates',
            'classical-exception', AUTHELIA_HOP_EXCEPTION),
        row('nebula', 'Overlays', 'Nebula certificates', 'Ed25519 (the CA) and X25519 (each host)', 'classical-no-pq',
            f'Nebula\'s certificates and handshake have no post-quantum option yet. {cas} Nebula CA(s){rot_note} in the vault.'),
        row('third-party-tools', 'Tools', 'Tools the controller installs, reads or plans', 'their own: age X25519, OpenVPN\'s easy-rsa RSA, SOPS and OpenBao OpenPGP, '
            'Kanidm WebAuthn, Beszel Ed25519', 'classical-no-pq',
            'Each tool decides its own algorithms, as its upstream ships it: the catalog installs it, the scans read its state, and a design can name '
            'it. The controller makes none of their keys.'),
        row('uefi-secure-boot', 'OS install', 'UEFI Secure Boot (shim, dbx, SBAT, kernel)', 'Authenticode SHA-256 with X.509 RSA-2048 keys (firmware chain)', 'classical-no-pq',
            'UEFI Secure Boot verifies loaders and kernels against the firmware\'s classical RSA-2048/SHA-256 chain (db, dbx, SBAT and sbverify). '
            'UEFI has no post-quantum alternative; the controller only reads the firmware\'s chain and makes no Secure Boot keys.'),
        row('nvme-auth-tls', 'Shares', 'NVMe over TCP authentication and TLS',
            'DH-HMAC-CHAP (dhgroup null default: symmetric HMAC-SHA512; optional classical ffdhe2048–8192) and TLS 1.3 PSK via tlshd',
            'classical-no-pq',
            'DH-HMAC-CHAP defaults to dhgroup null (pure symmetric HMAC-SHA512 over the vault secret, delivered via 0600 file and nvme-cli --config, never argv). '
            'Optional ffdhe groups are classical finite-field DH with no post-quantum option. NVMe/TCP TLS 1.3 uses a configured PSK imported from a 0600 file '
            'via nvme tls-key --import --keyfile; a PSK-only handshake (psk_ke) with SHA-384 is symmetric, while psk_dhe_ke depends on tlshd\'s TLS library.'),
    ]


# ── symmetric crypto (quantum-safe at 256 bits) ─────────────────────
def _symmetric(conn) -> list[dict]:
    return [
        row('vault-sealing', 'Vault', 'Vault sealing', 'AES-256-GCM, a key per row, wrapped by a key from Argon2id of the vault secret', 'pq',
            'Every private key and secret at rest. A quantum computer halves AES\'s strength at best, which leaves 128 bits.'),
        row('web-passwords', 'Accounts', 'Account passwords', 'argon2id, in the sign-in service\'s users file', 'pq',
            'A memory-hard hash; nothing in it is public-key crypto. The break-glass codes are SHA-256 of 256 random bits.'),
        row('sign-in-codes', 'Accounts', 'Second factor: authenticator app codes', 'TOTP (RFC 6238, HMAC)', 'pq',
            'A shared secret and a hash: symmetric only. Hardware keys as a second factor are the WebAuthn row.'),
        row('audit-chain', 'Audit', 'Audit log chain', 'HMAC-SHA-256', 'pq', 'Each entry is chained to the one before with a key from the vault.'),
        row('backup-files', 'Backups', 'This server\'s own backups', 'AES-256-GCM, a key from the vault secret', 'pq', 'Database backups, chunk by chunk.'),
        row('backup-tools', 'Backups', 'Backup jobs (restic, Borg, Kopia)', 'Their repository keys: AES-256 or ChaCha20-Poly1305 from a password', 'pq',
            'The repository key is a vault secret written to the host for the tool: symmetric only.'),
    ]


def inventory(conn, request_tls: dict | None = None, overview=None) -> dict:
    """{generated_at, summary: {pq, hybrid, classical_exception, classical_no_pq, needs_action}, sections: [{key, title, rows}]}.
    request_tls: pqtls.of_request for a web request, which adds the session's own row; None from the command line. overview: what an
    account may see of the SSH policy's overview (routes_pq.visible); None, all of it."""
    from . import errlog
    builders = {'channels': _channels, 'signatures': _signatures, 'ssh': lambda c: _ssh(c, overview), 'tls': lambda c: _tls(c, request_tls), 'wireguard': _wireguard,
                'other': _other, 'symmetric': _symmetric}
    sections = []
    for key, title in SECTIONS:
        try:
            rows = builders[key](conn)
        except Exception as exc:
            errlog.trace()
            rows = [row(f'{key}-unreadable', title, f'{title}: could not be read', 'not known', 'needs-action', f'Not known: {type(exc).__name__}: {str(exc)[:200]}',
                        'See the server log for the error.')]
        sections.append({'key': key, 'title': title, 'rows': rows})
    return {'generated_at': int(time.time()), 'summary': summary(sections), 'sections': sections}


def summary(sections) -> dict:
    """How many rows of each status the sections hold."""
    out = {s.replace('-', '_'): 0 for s in STATUSES}
    for s in sections:
        for r in s['rows']:
            out[r['status'].replace('-', '_')] += 1
    return out


def rows(inv: dict) -> list[dict]:
    """Every row of an inventory, with its section's key."""
    return [r | {'section': s['key']} for s in inv['sections'] for r in s['rows']]


# ── what the guard test holds the source tree to ────────────────────
# The classical public-key primitives as source text names them, in lower case and matched against the text lowered. A name in a
# comment counts: a comment that talks about one is as good a pointer to a use as the code beside it.
PRIMITIVES = {
    'ed25519': r'ed25519',
    'x25519': r'x25519',
    'curve25519': r'curve25519',
    'ecdsa': r'ecdsa',
    'ecdh': r'ecdh',
    'rsa': r'(?<![a-z0-9])rsa(?![a-z])',
    'nist-curve': r'(?<![a-z0-9])p-?(?:256|384|521)(?![0-9])|secp\d{3}|nistp\d{3}|prime256v1',
    'nebula': r'nebula',
    'webauthn': r'webauthn|fido',
    'pgp': r'(?<![a-z])(?:gpg|pgp|gnupg|openpgp)(?![a-z])',
    'age': r'age-keygen|(?<![\w-])age +-{1,2}[a-z]',
    'dh': r'dhparam|diffie-hellman|(?<![\w-])(?:ffdhe\d+|dhe)(?!\w)',
    'ssh-keygen-t': r'ssh-keygen[^\n]{0,60}?-t\s',
}
# Where the guard looks, below storageforge-indexer/: the app with its pages and plan-step templates, the Rust crates, and the scripts
# and proxy configuration of the images. Test folders and this file (which names every primitive) are left out.
SCAN = (('storageforge_index', ('.py', '.js', '.html', '.css', '.sh', '.yaml', '.sql')), ('agent', ('.rs', '.sh')), ('enclave', ('.rs', '.sh')),
        ('wire', ('.rs',)), ('docker', ('.sh', '.conf')), ('release', ('.sh', '.py')))
SCAN_SKIP = ('storageforge_index/cryptoinventory.py',)
_SSH_KEYS = {'ed25519': 'ssh-user-keys', 'ecdsa': 'ssh-user-keys', 'rsa': 'ssh-user-keys', 'nist-curve': 'ssh-user-keys'}
# A file (an fnmatch pattern, from storageforge-indexer/) → {primitive: the id of the row that covers it, or a tuple of ids}.
ACCOUNTED = {
    'storageforge_index/access.py': {'ed25519': 'scan-signing', 'ssh-keygen-t': 'scan-signing'},
    'storageforge_index/agentconsole.py': {'ed25519': 'ssh-user-keys'},
    'storageforge_index/agentmonitor.py': {'ed25519': ('noise-static-keys', 'ssh-host-keys')},
    'storageforge_index/agentreceiver.py': {'ed25519': ('noise-static-keys', 'agent-batch-signatures'), 'x25519': 'agent-tunnel'},
    'storageforge_index/agenttunnel.py': {'ed25519': 'noise-static-keys', 'x25519': 'agent-tunnel'},
    'storageforge_index/alerts.py': {'nebula': 'nebula'},
    'storageforge_index/authelia.py': {'ecdsa': 'authelia-hop', 'nist-curve': 'authelia-hop', 'x25519': 'authelia-hop', 'webauthn': 'webauthn'},
    'storageforge_index/backup.py': {'webauthn': 'webauthn'},                                   # security_webauthn is kept in an essentials backup
    'storageforge_index/catalog/age.yaml': {'age': 'third-party-tools'},
    'storageforge_index/catalog/beszel.yaml': {'ed25519': 'third-party-tools'},
    'storageforge_index/catalog/kanidm.yaml': {'webauthn': 'third-party-tools'},
    'storageforge_index/catalog/nebula-lighthouse.yaml': {'nebula': 'nebula'},
    'storageforge_index/catalog/openbao.yaml': {'pgp': 'third-party-tools'},
    'storageforge_index/catalog/openvpn.yaml': {'rsa': 'third-party-tools'},
    'storageforge_index/catalog/sops.yaml': {'pgp': 'third-party-tools'},
    'storageforge_index/changes.py': {'nebula': 'nebula'},
    'storageforge_index/mcp_server.py': {'webauthn': 'webauthn'},    # says FIDO2 step-up stays in the browser, never a tool
    'storageforge_index/cli.py': {'ed25519': 'ssh-user-keys', 'nebula': 'nebula', 'webauthn': 'webauthn'},
    'storageforge_index/cloudinit.py': {'ed25519': 'ssh-user-keys'},
    'storageforge_index/confread.py': {'nebula': 'nebula'},
    'storageforge_index/console.py': {'nebula': 'nebula'},
    'storageforge_index/deploy.py': {'ed25519': ('deploy-signing', 'ssh-user-keys')},
    'storageforge_index/enclave.py': {'ed25519': 'ssh-user-keys', 'x25519': 'enclave-channel', 'webauthn': 'webauthn'},
    'storageforge_index/enclave_start.py': {'webauthn': 'webauthn'},
    'storageforge_index/enclave_stepup.py': {'webauthn': 'webauthn'},
    'storageforge_index/hostbatch.py': {'ed25519': 'ssh-user-keys'},      # servers in bulk: the vault key it makes on first use
    'storageforge_index/hostkeys.py': {'ed25519': 'ssh-host-keys'},
    'storageforge_index/infragraph.py': {'nebula': 'nebula'},
    'storageforge_index/inframeasure.py': {'rsa': 'third-party-tools', 'nebula': 'nebula'},          # easy-rsa: OpenVPN's PKI, read by the scan
    'storageforge_index/jobs.py': {'ed25519': 'ssh-user-keys'},
    'storageforge_index/keyinstall.py': {'ecdsa': 'ssh-user-keys'},
    'storageforge_index/lockdown.py': {'x25519': 'wireguard-sfnet'},        # names a pair of the storage network with no preshared key proven: it makes no key
    'storageforge_index/migrations/*/002_vault_audit_graph.sql': _SSH_KEYS,
    'storageforge_index/migrations/*/036_security_more.sql': {'webauthn': 'webauthn'},
    'storageforge_index/migrations/*/046_enclave_layers.sql': {'webauthn': 'webauthn'},
    'storageforge_index/migrations/*/055_agent_tunnel.sql': {'x25519': 'agent-tunnel'},
    'storageforge_index/migrations/*/082_pq_verifiers.sql': {**_SSH_KEYS, 'ed25519': ('ssh-user-keys', 'deploy-signing', 'agent-signing')},
    'storageforge_index/migrations/*/083_host_tls.sql': {'x25519': 'tls-proxy'},
    'storageforge_index/migrations/*/088_scan_mldsa.sql': {'ed25519': 'scan-signing'},
    'storageforge_index/moves.py': {'ed25519': 'ssh-user-keys', 'ssh-keygen-t': 'ssh-user-keys'},
    'storageforge_index/nebulaca.py': {'ed25519': 'nebula', 'x25519': 'nebula', 'curve25519': 'nebula', 'nist-curve': 'nebula', 'nebula': 'nebula'},
    'storageforge_index/nettransport.py': {'rsa': 'ssh-host-keys', 'dh': 'ssh-kex-policy'},     # a legacy device's algorithms, in prefer mode only
    'storageforge_index/overlaykeys.py': {'ed25519': 'nebula', 'nebula': 'nebula'},
    'storageforge_index/overlays.py': {'rsa': 'third-party-tools', 'nebula': 'nebula'},
    'storageforge_index/permissions.py': {'nebula': 'nebula', 'webauthn': 'webauthn'},
    'storageforge_index/pkglist.py': {'pgp': 'upstream-signatures'},
    'storageforge_index/pqpolicy.py': {'x25519': 'ssh-kex-policy', 'curve25519': 'ssh-kex-policy', 'ecdh': 'ssh-kex-policy', 'nist-curve': 'ssh-kex-policy',
                                       'dh': 'ssh-kex-policy'},
    # pqsign.SSH_KEY_TYPES names the ECDSA and RSA key types ssh-keygen reads in a signers file: an operator's signers (toolbox)
    'storageforge_index/pqsign.py': {'ed25519': ('deploy-signing', 'agent-signing'), 'ecdsa': 'toolbox-operator-signers',
                                     'rsa': 'toolbox-operator-signers', 'nist-curve': 'toolbox-operator-signers'},
    'storageforge_index/pqtls.py': {'x25519': 'tls-proxy', 'nist-curve': 'tls-proxy', 'dh': 'tls-proxy'},
    'storageforge_index/rclone.py': {'x25519': 'ssh-kex-rclone'},
    'storageforge_index/routes_setup.py': {'webauthn': 'webauthn'},       # whether a person has a factor already (the sign-in service's answer)
    'storageforge_index/share_rclone.py': {'x25519': ('ssh-kex-rclone', 'tls-share-rclone')},
    'storageforge_index/steps_restoretest.py': {'x25519': 'ssh-kex-rclone'},    # the plan check of an rclone: repository
    'storageforge_index/remote.py': {'ecdsa': 'ssh-user-keys'},
    'storageforge_index/remotes.py': {'ed25519': ('ssh-user-keys', 'ssh-host-keys')},          # a remote node's tunnel login key, and the tunnel's host key
    'storageforge_index/rotation.py': {'ed25519': 'ssh-user-keys', 'ecdsa': 'ssh-user-keys', 'rsa': 'ssh-user-keys', 'nebula': 'nebula'},
    'storageforge_index/rostranspiler.py': {'x25519': 'wireguard-peers'},             # a device change's note for a peer added with no preshared key
    'storageforge_index/routecode.py': {'webauthn': 'webauthn'},
    'storageforge_index/routes_enclave.py': {'webauthn': 'webauthn'},
    'storageforge_index/routes_secplus.py': {'webauthn': 'webauthn'},
    'storageforge_index/routes_sshca.py': {'nebula': 'nebula'},
    'storageforge_index/scansign.py': {'ed25519': 'scan-signing', 'ecdsa': 'scan-signing', 'rsa': 'scan-signing'},
    'storageforge_index/secplus.py': {'pgp': 'upstream-signatures', 'ed25519': 'evidence-signatures'},
    'storageforge_index/server.py': {'ed25519': 'ssh-user-keys', 'webauthn': 'webauthn'},
    'storageforge_index/sfagent.py': {'ed25519': ('agent-signing', 'ssh-user-keys')},
    'storageforge_index/sfnet.py': {'ed25519': 'sfnet-directory', 'x25519': 'wireguard-sfnet'},
    'storageforge_index/sfnetwork.py': {'ed25519': 'sfnet-directory', 'x25519': 'wireguard-sfnet'},
    'storageforge_index/sfnetdevices.py': {'x25519': 'sfnet-operator-devices'},      # an operator device's key, made here only when asked ("make it for me")
    'storageforge_index/shares.py': {'nebula': 'nebula'},
    'storageforge_index/share_sftp.py': _SSH_KEYS,
    'storageforge_index/share_nvme.py': {'dh': 'nvme-auth-tls'},
    'storageforge_index/sshca.py': {'ed25519': 'ssh-ca', 'ecdsa': 'ssh-ca', 'rsa': 'ssh-ca', 'nist-curve': 'ssh-ca'},
    'storageforge_index/sshcerts.py': {'ed25519': 'ssh-ca'},
    'storageforge_index/static/admin.html': {'ed25519': 'ssh-user-keys'},
    'storageforge_index/static/adminview.js': {'ed25519': ('ssh-user-keys', 'deploy-signing'), 'webauthn': 'webauthn'},
    'storageforge_index/static/cloudinitwiz.js': {'ed25519': 'ssh-user-keys'},
    'storageforge_index/static/enclaveview.js': {'webauthn': 'webauthn'},
    'storageforge_index/static/kernel.js': {'ed25519': 'ssh-host-keys', 'webauthn': 'webauthn'},
    'storageforge_index/static/osinstallview.js': {'ed25519': 'ssh-user-keys'},
    'storageforge_index/static/planner.js': {'x25519': 'third-party-tools'},                  # a design's backup labelled "age X25519"
    'storageforge_index/static/pqsshview.js': {'x25519': 'ssh-kex-policy', 'webauthn': 'webauthn'},
    'storageforge_index/static/securitymore.js': {'ed25519': 'evidence-signatures', 'webauthn': 'webauthn'},
    'storageforge_index/static/securityview.js': {'webauthn': 'webauthn'},
    'storageforge_index/static/sfnetview.js': {'x25519': 'wireguard-sfnet'},
    'storageforge_index/static/sshcaview.js': {'ed25519': 'ssh-ca', 'x25519': 'nebula', 'nebula': 'nebula'},
    'storageforge_index/static/toolboxview.js': {'ed25519': 'toolbox-operator-signers', 'x25519': 'wireguard-peers'},   # a peer with no preshared key
    'storageforge_index/static/topology.js': {'x25519': 'third-party-tools'},
    'storageforge_index/static/winbox.js': {'x25519': 'wireguard-peers'},                     # New WireGuard Peer's preshared key: none
    'storageforge_index/steps_infra.py': {'x25519': 'wireguard-peers'},               # the wg-peer check's warning for a peer with no preshared key
    'storageforge_index/steps_osinstall.py': {'ed25519': 'ssh-user-keys', 'rsa': 'uefi-secure-boot'},
    'storageforge_index/steps_overlay.py': {'nebula': 'nebula'},
    'storageforge_index/steps_pqssh.py': {'x25519': 'ssh-kex-policy'},
    'storageforge_index/steps_runtime.py': {'pgp': 'upstream-signatures'},
    'storageforge_index/steps_services.py': {'nebula': 'nebula'},
    'storageforge_index/steps_truenas.py': {'ed25519': 'ssh-user-keys'},
    'storageforge_index/steps_vm.py': _SSH_KEYS,
    'storageforge_index/steps_xo.py': {'ed25519': 'ssh-user-keys'},
    'storageforge_index/tbadapters.py': {'x25519': 'wireguard-peers'},
    'storageforge_index/tlspeers.py': {'x25519': 'tls-clients', 'nist-curve': 'tls-clients', 'ecdh': 'tls-clients'},     # what the controller's TLS clients offer after the hybrids, and the (EC)DH group a check reads back
    'storageforge_index/tbadapters_a.py': {'nebula': 'nebula'},
    'storageforge_index/tbadapters_c.py': {'pgp': 'third-party-tools', 'age': 'third-party-tools'},
    'storageforge_index/tbbundles.py': {'nebula': 'nebula'},
    'storageforge_index/toolbox.py': {'ed25519': ('toolbox-operator-signers', 'upstream-signatures'), 'ecdsa': 'toolbox-operator-signers',
                                      'rsa': 'toolbox-operator-signers', 'nist-curve': 'toolbox-operator-signers', 'nebula': 'nebula'},
    'storageforge_index/users.py': {'webauthn': 'webauthn'},
    'storageforge_index/vault.py': {'ed25519': 'ssh-user-keys', 'ecdsa': 'ssh-user-keys', 'rsa': 'ssh-user-keys', 'webauthn': 'webauthn'},
    'storageforge_index/webauthn.py': {'ecdsa': 'webauthn', 'nist-curve': 'webauthn', 'webauthn': 'webauthn'},
    'storageforge_index/webca.py': {'ecdsa': 'web-authority', 'nist-curve': 'web-authority'},
    'storageforge_index/wlexport.py': {'pgp': 'upstream-signatures'},
    'agent/examples/sigcheck.rs': {'ed25519': 'agent-signing'},
    'agent/src/batchsig.rs': {'ed25519': 'agent-batch-signatures'},
    'agent/src/bin/agent.rs': {'ed25519': ('agent-signing', 'release-signers-agent')},
    'agent/src/console.rs': {'ed25519': 'ssh-user-keys', 'rsa': 'ssh-user-keys'},
    'agent/src/host.rs': {'ed25519': 'ssh-host-keys'},
    'agent/src/identity.rs': {'ed25519': ('noise-static-keys', 'agent-batch-signatures')},
    'agent/src/manifest.rs': {'ed25519': 'agent-signing'},
    'agent/src/needs.rs': {'ed25519': 'ssh-user-keys'},                                        # key files a plugin may never be given
    'agent/src/plugin.rs': {'ed25519': 'agent-signing'},
    'agent/src/request.rs': {'ed25519': 'agent-signing'},
    'agent/src/sig.rs': {'ed25519': ('agent-signing', 'agent-batch-signatures'), 'rsa': 'agent-signing'},
    'agent/src/supervise.rs': {'ed25519': 'agent-batch-signatures'},
    'agent/src/tunnel.rs': {'ed25519': 'noise-static-keys', 'x25519': 'agent-tunnel'},
    'agent/src/windows.rs': {'ed25519': 'agent-signing'},
    'enclave/image/sign.sh': {'ed25519': 'release-signers-enclave'},
    'release/sign.sh': {'ed25519': ('release-signers-agent', 'release-signers-catalog', 'release-signers-enclave')},
    'enclave/src/main.rs': {'ed25519': 'ssh-user-keys', 'x25519': 'enclave-channel', 'curve25519': 'enclave-channel', 'ecdsa': ('ssh-user-keys', 'webauthn'),
                            'rsa': 'ssh-user-keys', 'nist-curve': ('ssh-user-keys', 'webauthn'), 'webauthn': 'webauthn'},
    'wire/src/noise.rs': {'x25519': 'agent-tunnel', 'curve25519': 'agent-tunnel'},
    'docker/init-secrets.sh': {'nist-curve': 'tls-certificates'},
    'docker/nginx*.conf': {'x25519': 'tls-proxy', 'ecdh': 'tls-proxy', 'nist-curve': 'tls-proxy'},
    'docker/edge/nginx.conf': {'x25519': 'tls-proxy', 'ecdh': 'tls-proxy', 'nist-curve': 'tls-proxy'},    # the edge controller's proxy; its own inventory (storageforge_edge/inventory.py) has the detail
    'storageforge_index/edgeconnection.py': {'x25519': 'wireguard-peers'},            # this controller's own way in over the edge network (its row, edge-admin-tunnel, when it has one)
    'storageforge_index/steps_edgeexit.py': {'ecdsa': 'tls-certificates', 'nist-curve': 'tls-certificates'},    # an exit's public ACME certificate (P-384); the edge controller's own inventory has the row, exit-certificate
    'docker/files/nginx.conf': {'x25519': 'tls-proxy', 'ecdh': 'tls-proxy', 'nist-curve': 'tls-proxy'},     # SF Files' own proxy: the same groups, hybrids first
    'docker/tunnel/entrypoint.sh': {'ed25519': 'ssh-host-keys', 'ssh-keygen-t': 'ssh-host-keys'},
}
