"""Deploys from the web UI: StorageForge signs a script, a restricted runner on the host checks it and runs it as root.

    vault: storageforge-signing (ed25519) ──SSHSIG──► request = header (host, issued, nonce, args) + script + signature
    vault: storageforge-signing-mldsa87 (ML-DSA-87) ──► the ML-DSA block after it, for a host that pinned that key (pqsign.py)
    vault: storageforge-deploy  (ed25519) ──ssh──► storageforge-deploy@host
        authorized_keys: restrict,command="sudo -n /usr/local/sbin/storageforge-run"    (whatever ssh asks for)
        sudoers:         storageforge-run, storageforge-job --serve *                     (nothing else)
        storageforge-run: verify the signature (ssh-keygen -Y verify, and openssl for ML-DSA-87 where it is pinned), this host (short name, and the machine id
                          from its last scan), issued < 10 min ago, nonce unused (claimed atomically),
                          then bash <script> <args> as root; output and exit code come back over ssh

The deploy key alone runs nothing: every request needs a fresh signature from the signing key, which never leaves
the vault. Setting a host up takes root once: a sudo password typed into the request (never stored), or the
setup script run by hand. See deployments-design.md.
"""
from __future__ import annotations

import base64
import collections
import hashlib
import json
import re
import secrets
import shlex
import struct
import subprocess
import threading
import time
import uuid
from contextlib import contextmanager

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from . import errlog, hostpaths, names, pqsign
from .db import Database
from .moves import host_slug
from .remote import REFUSE_APPLIANCE, NoManagementPath, RemoteError, Transport, child_env
from .runner import connect_address, ephemeral_agent, known_hosts_path
from .sshwire import put
from .vault import AuditLog, NoBinding, Vault, VaultError, actor_name

SIGNING_KEY = 'storageforge-signing'
PQ_KEY = pqsign.twin_name(SIGNING_KEY)          # its ML-DSA-87 twin: storageforge-signing-mldsa87
RUN_VERSION = 2                                 # the request version a pinned runner takes; 1 is Ed25519 alone
DEPLOY_KEY = 'storageforge-deploy'
DEPLOY_USER = 'storageforge-deploy'
NAMESPACE = 'storageforge-deploy'
RUNNER = '/usr/local/sbin/storageforge-run'
JOBBIN = '/usr/local/sbin/storageforge-job'
MAX_OUTPUT = 256 * 1024
ARG_RE = re.compile(r'[A-Za-z0-9=_./:,@+-]{1,200}')
REFUSED = 97                                   # the runner's exit code for a request it would not run
UNFINISHED = re.compile(r'^  (?:\x1b\[[0-9;]*m)?missing\b', re.M)   # during an apply, a "missing" line is a step not done
FINISHED = ('ok', 'incomplete')                # the script ran to its end; 'incomplete' left steps for the operator
_host_locks: dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()
_running_nonces: set[str] = set()      # runs this process has under way: the host only records a run when it ends


class DeployError(RuntimeError):
    pass


# ── signatures (OpenSSH SSHSIG, verified on hosts with ssh-keygen -Y verify) ──
_s = put          # a length-prefixed SSH string (sshwire); tests build keys with deploy._s


def sshsig(key: ed25519.Ed25519PrivateKey, message: bytes, namespace: str = NAMESPACE) -> str:
    """An armored SSH signature of message, as ssh-keygen -Y sign writes it (PROTOCOL.sshsig, sha512)."""
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    signed = b'SSHSIG' + _s(namespace.encode()) + _s(b'') + _s(b'sha512') + _s(hashlib.sha512(message).digest())
    blob = (b'SSHSIG' + struct.pack('>I', 1) + _s(_s(b'ssh-ed25519') + _s(pub)) + _s(namespace.encode()) + _s(b'')
            + _s(b'sha512') + _s(_s(b'ssh-ed25519') + _s(key.sign(signed))))
    b64 = base64.b64encode(blob).decode()
    return ('-----BEGIN SSH SIGNATURE-----\n' + '\n'.join(b64[i:i + 70] for i in range(0, len(b64), 70))
            + '\n-----END SSH SIGNATURE-----\n')


def request(key: ed25519.Ed25519PrivateKey, host: str, script: str, args=(), now: float | None = None,
            machine: str | None = None, nonce: str | None = None, pq=None, pq_public: bytes | None = None) -> bytes:
    """The bytes storageforge-run reads from stdin: a signed header + script for one host, usable once. machine is
    the host's /etc/machine-id (from its scans): when given, no other machine runs it, even one with the same name. pq: the
    ML-DSA-87 twin's signer, for a host that pinned it: the request is then version 2, with both signatures (pq_public: the key
    the host pinned, which must be the one that signs). Without it, version 1 with Ed25519 alone, which a pinned host refuses."""
    for a in args:
        if not ARG_RE.fullmatch(a):
            raise ValueError(f'argument not allowed: {a!r}')
    if machine and not names.HEX32.fullmatch(machine):
        raise ValueError('bad machine id')
    nonce = nonce or secrets.token_hex(16)
    if not names.HEX32.fullmatch(nonce):
        raise ValueError('bad nonce')
    header = (f'host: {host_slug(host)}\nissued: {int(now or time.time())}\nnonce: {nonce}\n'
              + (f'machine: {machine}\n' if machine else '') + f'args: {" ".join(args)}\n\n')
    payload = (header + script).encode()
    if pq is None:
        sig = sshsig(key, payload).encode()
        return f'STORAGEFORGE-RUN 1\n{len(payload)}\n{len(sig)}\n'.encode() + payload + sig
    sig = pqsign.hybrid(key, pq, payload, NAMESPACE, pq_public).encode()
    return f'STORAGEFORGE-RUN {RUN_VERSION}\n{len(payload)}\n{len(sig)}\n'.encode() + payload + sig


# ── what goes on the host ───────────────────────────────────────────
RUNNER_SCRIPT = r"""#!/bin/bash
# storageforge-run: runs a script as root only if StorageForge signed it for this host in the last 10 minutes.
# Installed by the StorageForge deploy setup. storageforge-deploy's SSH key can start nothing else (forced command).
# Version 2: where the setup pinned an ML-DSA-87 key ($ETC/mldsa87.pub), a request carries that signature too and openssl checks it.
set -uo pipefail
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
umask 077
ETC=/etc/storageforge STATE=/var/lib/storageforge/run LOG=/var/log/storageforge/run.log MID=/etc/machine-id OPENSSL=openssl
[[ -r $MID ]] || MID=/var/lib/dbus/machine-id
if ((EUID != 0)); then   # tests run it unprivileged; under sudo the environment is reset, so root never sees these
  ETC=${STORAGEFORGE_RUN_ETC:-$ETC} STATE=${STORAGEFORGE_RUN_STATE:-$STATE} LOG=${STORAGEFORGE_RUN_LOG:-$LOG}
  MID=${STORAGEFORGE_RUN_MACHINE_ID:-$MID} OPENSSL=${STORAGEFORGE_RUN_OPENSSL:-$OPENSSL}
fi
log() { mkdir -p "${LOG%/*}" 2>/dev/null; printf '%s %s\n' "$(date '+%F %T')" "$*" >>"$LOG" 2>/dev/null || true; }
die() { echo "storageforge-run: $*" >&2; log "refused: $*"; exit 97; }
slug() { local n=${1%%.*}; n=$(tr 'A-Z' 'a-z' <<<"$n" | tr -cd 'a-z0-9_-'); echo "${n:-unknown}"; }
""" + pqsign.BASH_VERIFY.lstrip('\n') + r"""
IFS= read -r magic || die "no request"
case $magic in
  'STORAGEFORGE-RUN 2') version=2 ;;
  'STORAGEFORGE-RUN 1') version=1 ;;
  *) die "not a StorageForge request" ;;
esac
pinned=
[[ -e $ETC/mldsa87.pub ]] && pinned=yes
# a host that pinned an ML-DSA key takes nothing signed with Ed25519 alone, whatever the controller sends
[[ $version == 2 || -z $pinned ]] || die "this host pinned a post-quantum (ML-DSA-87) signing key, and a version 1 request has no such signature"
IFS= read -r plen || die "no length"
IFS= read -r slen || die "no length"
[[ $plen =~ ^[0-9]{1,8}$ && $slen =~ ^[0-9]{1,5}$ ]] || die "bad lengths"
((10#$slen <= 16384)) || die "the signature is over 16 KiB"
payload= sig=
IFS= read -r -d '' -N "$plen" payload
((${#payload} == plen)) || die "short request"
IFS= read -r -d '' -N "$slen" sig
((${#sig} == slen)) || die "short signature"
work=$(mktemp -d /run/sf-run.XXXXXX 2>/dev/null || mktemp -d /tmp/sf-run.XXXXXX) || die "no temporary directory"     # /run: job keys stay off the disk
trap 'rm -rf "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 143' TERM
printf '%s' "$payload" >"$work/payload"
printf '%s' "$sig" >"$work/sigs"
# the shape of the signature text first, as every verifier checks it (pqsign.py); then ssh-keygen is given the SSH signature alone,
# armored again: an older OpenSSH never meets the ML-DSA block, and reads nothing the shape check did not
why=$(sf_sig_split "$work/sigs" "$work") || die "the signature text $why"
ssh-keygen -Y verify -f "$ETC/allowed_signers" -I storageforge -n storageforge-deploy -s "$work/sig.ssh" \
  <"$work/payload" >/dev/null 2>&1 || die "the signature does not verify"
pq=none
if [[ -n $pinned ]]; then
  # required: the ML-DSA-87 signature is checked, or nothing runs. preferred (the setup found an openssl older than 3.5): checked
  # where this openssl can, else the run log says it was not and Ed25519 alone stands
  mode=$(head -c 16 "$ETC/pq_signatures" 2>/dev/null | tr -cd '[:lower:]')
  [[ $mode == preferred ]] || mode=required
  why=$(sf_mldsa_verify "$work/sigs" "$work/payload" "$ETC/mldsa87.pub" storageforge-deploy "$work" "$OPENSSL")
  case $? in
    0) pq=verified ;;
    2) [[ $mode == preferred ]] || die "this host's openssl cannot verify ML-DSA-87 signatures (OpenSSL 3.5 or later can), and they are required here"
       pq=unchecked
       log "post-quantum signature not checked: this host's openssl cannot verify ML-DSA-87 (pq_signatures=preferred); the Ed25519 signature was" ;;
    *) die "the post-quantum (ML-DSA-87) signature ${why:-does not verify}" ;;
  esac
fi
host= issued= nonce= args= machine=
while IFS= read -r line; do
  [[ -z $line ]] && break
  case $line in
    'host: '*) host=${line#host: } ;;
    'machine: '*) machine=${line#machine: } ;;
    'issued: '*) issued=${line#issued: } ;;
    'nonce: '*) nonce=${line#nonce: } ;;
    'args: '*) args=${line#args: } ;;
  esac
done <"$work/payload"
me=$(slug "$(uname -n)")
[[ $host == "$me" ]] || die "signed for $host, but this is $me"
if [[ -n $machine ]]; then   # the short name can repeat across machines; the machine id does not
  mid=$(cat "$MID" 2>/dev/null)
  [[ $machine =~ ^[0-9a-f]{32}$ && $machine == "$mid" ]] || die "signed for machine $machine, but this is ${mid:-a machine without a machine id}"
fi
now=$(date +%s)
[[ $issued =~ ^[0-9]{9,11}$ ]] || die "bad issue time"
((now - issued <= 600 && issued - now <= 300)) || die "the request is too old, or the clocks differ (issued $issued, now $now)"
[[ $nonce =~ ^[0-9a-f]{32}$ ]] || die "bad nonce"
mkdir -p "$STATE/seen" || die "cannot write $STATE"
find "$STATE/seen" -type f -mmin +1440 -delete 2>/dev/null
( set -o noclobber; : >"$STATE/seen/$nonce" ) 2>/dev/null || die "this request was already used"   # atomic: one run per nonce
[[ $args =~ ^[A-Za-z0-9=_./:,@+\ -]*$ ]] || die "bad arguments"
read -r -a argv <<<"$args"
sed '1,/^$/d' "$work/payload" >"$work/script"
# a preferred host says on each run whether it checked the ML-DSA-87 signature, under this run's nonce, which only the controller
# shares, so nothing the script prints can say it for it: the controller's record follows this openssl (deploy.record_run_pq)
if [[ $pq == verified && ${mode:-} == preferred ]]; then echo "storageforge-run-pq: $nonce verified" >&2
elif [[ $pq == unchecked ]]; then
  echo "storageforge-run-pq: $nonce unchecked: this host's openssl cannot verify ML-DSA-87 (3.5 or later can), so only the Ed25519 signature was checked (pq_signatures=preferred)" >&2
fi
log "run $nonce $(sha256sum <"$work/script" | cut -c1-16) args=[$args] pq=$pq"
cd /
umask 022     # the runner's own files stay private above; what a script makes (shared folders, config) must not
bash "$work/script" "${argv[@]}"
rc=$?
log "done $nonce rc=$rc"
mkdir -p "$STATE" 2>/dev/null || true
printf '{"nonce":"%s","rc":%d,"started":%d,"finished":%d}\n' "$nonce" "$rc" "$now" "$(date +%s)" >>"$STATE/runs.jsonl" 2>/dev/null || true
chmod 0644 "$STATE/runs.jsonl" 2>/dev/null || true
exit $rc
"""

# Prepended to every signed script: brings an older storageforge-run up to date (machine-id binding, atomic nonce
# claims) without running the setup again. Silent, so it cannot mix into data streamed on stdout (restores).
# It is line 1 of the script, so it carries the shebang: a storage task installs this very file ($0) as the
# ExecStart of its systemd unit, and without #! the kernel refuses to run it (203/EXEC).
# Not when an installed copy runs: a task's timer would put back whatever runner its copy holds, older or not, on every tick.
RUNNER_UPDATE = ('#!/bin/bash\n'
                 # nothing is installed unless the copy was written whole: an empty runner locks every deploy out of the host
                 'if ((EUID == 0)) && [[ $0 != /usr/local/lib/storageforge/* ]]; then _sf_new=$(mktemp) && cat >"$_sf_new" <<\'STORAGEFORGE_RUNNER_UPDATE\' &&\n'
                 + RUNNER_SCRIPT + 'STORAGEFORGE_RUNNER_UPDATE\n'
                 f'  [ -s "$_sf_new" ] && {{ cmp -s "$_sf_new" {RUNNER} || install -o root -g root -m 0755 "$_sf_new" {RUNNER}; }}\n'
                 'rm -f "$_sf_new"; unset _sf_new; fi >/dev/null 2>&1\n'
                 'umask 022\n')         # an older runner still in charge of this very run leaves 077

SETUP = r"""set -eu
%(refuse)s
U=%(user)s
HOME_DIR=/var/lib/storageforge/deploy
command -v ssh-keygen >/dev/null 2>&1 || { echo "ssh-keygen is missing: install openssh-client" >&2; exit 3; }
command -v visudo >/dev/null 2>&1 || { echo "sudo is missing: install sudo" >&2; exit 3; }
command -v bash >/dev/null 2>&1 || { echo "bash is missing" >&2; exit 3; }
for c in useradd usermod install mktemp; do
  command -v "$c" >/dev/null 2>&1 || { echo "$c is missing: deploys need a full userland (on Alpine: apk add shadow coreutils)" >&2; exit 3; }
done
command -v ssh >/dev/null 2>&1 || { echo "ssh is missing: install the OpenSSH client" >&2; exit 3; }
ver=$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9]*\)\.\([0-9]*\).*/\1 \2/p')
set -- $ver
if [ "${1:-0}" -lt 8 ] || { [ "${1:-0}" -eq 8 ] && [ "${2:-0}" -lt 1 ]; }; then
  echo "OpenSSH ${1:-?}.${2:-?} is too old: signed deploys need ssh-keygen -Y (OpenSSH 8.1 or later)" >&2; exit 3
fi
install -d -o root -g root -m 0755 /etc/storageforge /etc/storageforge/jobs /etc/storageforge/serve /var/lib/storageforge /var/log/storageforge
if ! id "$U" >/dev/null 2>&1; then
  useradd --system --home-dir "$HOME_DIR" --create-home --shell /bin/sh --comment "StorageForge deploys" "$U"
  echo "created user $U"
fi
usermod -p '*' "$U"            # no password, but not locked: sshd without PAM refuses key logins to locked accounts
install -d -o "$U" -g root -m 0750 "$HOME_DIR"
install -d -o root -g root -m 0755 "$HOME_DIR/.ssh"
printf 'storageforge namespaces="storageforge-deploy" %%s\n' %(signer)s >/etc/storageforge/allowed_signers
chmod 0644 /etc/storageforge/allowed_signers
%(pin_pq)stmp=$(mktemp)
cat >"$tmp" <<'STORAGEFORGE_RUNNER'
%(runner)sSTORAGEFORGE_RUNNER
install -o root -g root -m 0755 "$tmp" %(runner_path)s
rm -f "$tmp"
# the deploy key can only start the runner; job keys (added by deploys) can only reach their own job
keys=$HOME_DIR/.ssh/authorized_keys
{ printf 'restrict,command="sudo -n %(runner_path)s" %%s\n' %(deploy)s
  [ -f "$keys" ] && grep -F 'storageforge-job --serve' "$keys" || true; } >"$keys.new"
chown root:root "$keys.new"; chmod 0644 "$keys.new"; mv "$keys.new" "$keys"
sudo_tmp=$(mktemp)
cat >"$sudo_tmp" <<STORAGEFORGE_SUDO
Defaults:$U !requiretty
$U ALL=(root) NOPASSWD: %(runner_path)s, %(job_path)s --serve *
STORAGEFORGE_SUDO
visudo -cf "$sudo_tmp" >/dev/null || { rm -f "$sudo_tmp"; echo "visudo rejected the sudoers rule" >&2; exit 4; }
install -o root -g root -m 0440 "$sudo_tmp" /etc/sudoers.d/storageforge-deploy
rm -f "$sudo_tmp"
if command -v sshd >/dev/null 2>&1 && sshd -T 2>/dev/null | grep -qiE '^(allowusers|allowgroups) '; then
  echo "note: sshd_config has AllowUsers/AllowGroups: add $U there, or deploys cannot log in" >&2
fi
echo "deploy access is ready: $U may only run signed StorageForge scripts"
"""

# The ML-DSA-87 twin of the signing key, pinned by the setup: from then on the runner takes only requests signed with both. Required
# where this openssl verifies ML-DSA-87 (OpenSSL 3.5 or later); preferred where it cannot yet, and then each run left unchecked is
# logged. The key is the base64 of its raw 2592 bytes, one line: the runner compares it with the key in each signature and builds
# the DER openssl reads from it. The last line tells the controller which it was (SETUP_PQ_RE).
PIN_PQ = r"""E=%(etc)s
printf '%%s\n' %(mldsa)s >"$E/mldsa87.pub.new"
chmod 0644 "$E/mldsa87.pub.new"
mv "$E/mldsa87.pub.new" "$E/mldsa87.pub"
if command -v openssl >/dev/null 2>&1 && openssl list -signature-algorithms 2>/dev/null | grep -q 'ML-DSA-87'; then pq=required; else pq=preferred; fi
echo "$pq" >"$E/pq_signatures"
chmod 0644 "$E/pq_signatures"
echo "storageforge-pq-signatures: $pq"
"""

REMOVE = r"""set -eu
U=%(user)s
rm -f /etc/sudoers.d/storageforge-deploy %(runner_path)s /etc/storageforge/allowed_signers /etc/storageforge/mldsa87.pub /etc/storageforge/pq_signatures
if id "$U" >/dev/null 2>&1; then
  # its last login outlives the deploy by a few seconds, and userdel refuses while a process of its is alive
  for _ in 1 2 3 4 5 6 7 8; do pgrep -u "$U" >/dev/null 2>&1 || break; sleep 1; done
  pkill -KILL -u "$U" 2>/dev/null || true; sleep 1
  userdel -r "$U" 2>/dev/null || userdel "$U"
fi
rm -rf /var/lib/storageforge/deploy
echo "deploy access removed. Jobs installed on this host keep running on their timers (remove them first to stop them), but a job or snapshot send that logs in to this host from another one used this account and stops: move or remove those first"
"""


def pin_pq_script(mldsa_pub: str, etc: str = '/etc/storageforge') -> str:
    return PIN_PQ % {'etc': shlex.quote(etc), 'mldsa': shlex.quote(pqsign.public_b64(mldsa_pub))}


def setup_script(signer_pub: str, deploy_pub: str, *, mldsa_pub: str) -> str:
    """mldsa_pub: the public line of the signing key's ML-DSA-87 twin (ensure_pq_key), which the host pins beside it."""
    return SETUP % {'refuse': REFUSE_APPLIANCE, 'user': DEPLOY_USER, 'signer': shlex.quote(' '.join(signer_pub.split()[:2])),
                    'deploy': shlex.quote(' '.join(deploy_pub.split()[:2]) + ' storageforge:deploy'), 'pin_pq': pin_pq_script(mldsa_pub),
                    'runner': RUNNER_SCRIPT, 'runner_path': RUNNER, 'job_path': JOBBIN}


def remove_script() -> str:
    return REMOVE % {'user': DEPLOY_USER, 'runner_path': RUNNER}


# ── keys, access, bindings ──────────────────────────────────────────
def managed_binding(binding: dict) -> bool:
    """The exact-host login installed and removed by signed deploy enrollment."""
    return (binding['kind'] == 'host' and binding['key'] == DEPLOY_KEY and binding['user'] == DEPLOY_USER
            and 'deploy' in binding['actions'].split(','))


def _enrollment_binding(vault, addr, remove=False):
    for b in vault.bindings():
        if b['pattern'] == addr and b['key'] == DEPLOY_KEY and b['user'] == DEPLOY_USER:
            if managed_binding(b):
                return b['binding_id']
            if not remove:
                raise ValueError(f'Unbind SSH binding #{b["binding_id"]} in Admin → Connections before setting up signed deploy access.')
    return None


def ensure_keys(vault: Vault) -> tuple[str, str]:
    """The signing and deploy keys, made on first use. Returns their public lines."""
    have = {k['name'] for k in vault.list_keys()}
    if SIGNING_KEY not in have:
        vault.generate_key(SIGNING_KEY, comment='storageforge:signing')
    if DEPLOY_KEY not in have:
        vault.generate_key(DEPLOY_KEY, comment='storageforge:deploy')
    return vault.public_key(SIGNING_KEY), vault.public_key(DEPLOY_KEY)


def ensure_pq_key(vault: Vault) -> str:
    """The signing key's ML-DSA-87 twin, made on first use. Returns its public line."""
    return pqsign.ensure_twin(vault, SIGNING_KEY, comment='storageforge:signing-mldsa87')


def _signer(vault: Vault) -> ed25519.Ed25519PrivateKey:
    kid = vault.conn.scalar('SELECT key_id FROM ssh_keys WHERE name = :n', {'n': SIGNING_KEY})
    if kid is None:
        raise DeployError('no signing key yet: set up deploy access on a host first')
    return vault.signing_key(kid)        # with the enclave it signs inside it: sshsig needs only public_key() and sign()


# The run that proves a setup worked. Its second line reads back what the host pinned for post-quantum signatures, so the host is
# recorded as it is (pqsign.pinned), whoever ran its setup: the mode, the SHA-256 of the ML-DSA key, and whether openssl verifies it.
PROBE = ('echo "signed runs work on $(uname -n): $(id -un), $(ssh -V 2>&1)"\n'
         'f=/etc/storageforge; if [ "$(id -u)" != 0 ]; then f=${STORAGEFORGE_RUN_ETC:-$f}; fi\n'      # as the runner: tests only
         'if [ -s $f/mldsa87.pub ]; then k=$(base64 -d <$f/mldsa87.pub | sha256sum | cut -c1-64); else k=none; fi\n'
         'o=openssl; if [ "$(id -u)" != 0 ]; then o=${STORAGEFORGE_RUN_OPENSSL:-$o}; fi\n'                            # the runner's openssl
         'if "$o" list -signature-algorithms 2>/dev/null | grep -q ML-DSA-87; then o=yes; else o=no; fi\n'
         'echo "storageforge-pq: mode=$(head -c 16 $f/pq_signatures 2>/dev/null | tr -cd "[:lower:]") key=$k openssl-mldsa=$o"\n')
PROBE_RE = re.compile(r'^storageforge-pq: mode=([a-z]*) key=([0-9a-f]{64}|none) openssl-mldsa=(yes|no)$', re.M)
SETUP_PQ_RE = re.compile(r'^storageforge-pq-signatures: (required|preferred)$', re.M)


def record_pq(conn, name: str, text: str, actor: str, runner_version: int | None = RUN_VERSION) -> dict | None:
    """Record what the host's runner pinned, from the probe's line (PROBE_RE) in text; None when text has no such line."""
    found = PROBE_RE.findall(text or '')
    if not found:
        return None
    mode, key, capable = found[-1]
    pinned = mode in ('required', 'preferred') and key != 'none'
    pqsign.record(conn, 'deploy', name, mode=mode if pinned else None, public=key if pinned else None, capable=capable == 'yes',
                  runner_version=runner_version, actor=actor)
    return pqsign.pinned(conn, 'deploy', name)


def _pq_for(v: Vault, conn, name: str, want: bool | None):
    """(signer, public key) of the ML-DSA twin for a request to this host, or (None, None) for Ed25519 alone. want None: as the host
    pinned (pqsign.pinned); True or False: a probe that has to find out."""
    if want is False:
        return None, None
    if want is None:
        row = pqsign.pinned(conn, 'deploy', name)
        if not row:
            return None, None
        line = pqsign.twin_public(conn, SIGNING_KEY)
        if not line or pqsign.sha256_hex(line) != row['mldsa_sha256']:
            raise DeployError(f'{name} pinned another ML-DSA-87 key than {PQ_KEY} in this vault, and takes no request signed without it: '
                              'set up deploy access again')
    else:
        line = ensure_pq_key(v)
    return pqsign.twin_signer(v, SIGNING_KEY), pqsign.public_raw(line)


RUN_PQ = 'storageforge-run-pq: {nonce} (verified|unchecked)'


def record_run_pq(conn, name: str, nonce: str, text: str) -> None:
    """What a 'preferred' runner said about this run (RUN_PQ, under the run's nonce): whether its openssl checked the ML-DSA-87
    signature. The host's record follows it (pqsign.checked), so one upgraded to OpenSSL 3.5 stops being flagged, and one that cannot
    check is flagged, without a new setup. Never fails a run."""
    try:
        said = re.findall('^' + RUN_PQ.format(nonce=re.escape(nonce)), text or '', re.M)
        if said and pqsign.pinned(conn, 'deploy', name):
            pqsign.checked(conn, 'deploy', name, said[0] == 'verified')
    except Exception:
        errlog.trace()


def pq_flagged(conn) -> list[dict]:
    """Deploy hosts whose runner checks Ed25519 alone, each with what to do: one set up before post-quantum signatures ('set up deploy
    access again to get post-quantum signatures'), and one set up 'preferred' whose openssl cannot verify ML-DSA-87 (upgrade it, then
    set up again). For the inventory, with pqsign.verifiers for the whole picture."""
    return [r for r in pqsign.verifiers(conn) if r['kind'] == 'deploy' and r['setup_again']]


def canonical(conn, host: str) -> str:
    # by name, then by the address it was scanned at; the IP a host reports about itself only as a last resort
    row = conn.all("""SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h) OR ssh_host = :h OR ip_address = :h
                      ORDER BY CASE WHEN lower(hostname) = lower(:h) THEN 0 WHEN ssh_host = :h THEN 1 ELSE 2 END""",
                   {'h': host})
    return row[0][0] if row else host


def known(conn, host) -> str | None:
    """The scanned host a typed name or address stands for (canonical's order), or None when it names none. An empty
    name names none. Callers raise their own error: security.known_host, sshcerts._known_host, clamav.deploy_items."""
    h = str(host or '').strip()
    if not h:
        return None
    name = canonical(conn, h)
    return name if conn.scalar('SELECT 1 FROM hosts WHERE hostname = :h', {'h': name}) else None


def _machine(conn, name: str) -> str | None:
    """The machine id the host reported in its last scan; deploys are signed for that machine only."""
    return conn.scalar('SELECT machine_id FROM hosts WHERE hostname = :h', {'h': name}) or None


def set_access(conn, host: str, state: str, detail: str, actor: str):
    conn.execute('DELETE FROM deploy_access WHERE host = :h', {'h': host})
    conn.execute('INSERT INTO deploy_access (host, state, detail, updated_at, updated_by) VALUES (:h, :s, :d, :t, :a)',
                 {'h': host, 's': state, 'd': detail[-2000:], 't': int(time.time()), 'a': actor})


def access(conn) -> list[dict]:
    rows = conn.all("""SELECT h.hostname, a.state, a.detail, a.updated_at, a.updated_by FROM hosts h
                       LEFT JOIN deploy_access a ON a.host = h.hostname ORDER BY h.hostname""")
    return [{'host': h, 'state': s or 'none', 'detail': d, 'updated_at': t, 'updated_by': by} for h, s, d, t, by in rows]


def ready(conn, host: str) -> bool:
    return conn.scalar("SELECT count(*) FROM deploy_access WHERE host = :h AND state = 'ready'", {'h': canonical(conn, host)}) > 0


def setup_for_download(db, conn) -> str:
    with Vault(db, conn).unlock() as v:
        return setup_script(*ensure_keys(v), mldsa_pub=ensure_pq_key(v))


def enroll(db, conn, host: str, password: str, admin_user: str | None = None, actor: str | None = None,
           remove: bool = False, admin_key: str | None = None) -> dict:
    """Set deploy access up on host (or remove it) with sudo once, bind the deploy key, and prove a signed run works."""
    from .access import sudo_run
    from .preflight import facts_from_scan, findings, recheck
    actor = actor or actor_name()
    name, addr = canonical(conn, host), connect_address(conn, host)
    if conn.scalar('SELECT count(*) FROM network_devices WHERE name = :n', {'n': name}):
        raise DeployError(f'{name} is a network device: it takes changes from the management planner, not deploys')
    if not remove:      # a host deploys can't run on: say so before any password goes anywhere
        facts = facts_from_scan(conn, name)
        crit = [i['text'] for i in findings(facts) if i['level'] == 'crit']
        if crit:            # the scan may be older than the fix: ask the host again before refusing
            try:
                crit = [i['text'] for i in findings(recheck(db, conn, name, facts)) if i['level'] == 'crit']
                why = ''
            except Exception as exc:  # noqa: BLE001 - any failure to ask leaves the scan's answer, and says so
                why = f' (from its last scan: asking it again failed: {str(exc).strip()[-200:] or type(exc).__name__})'
        if crit:
            raise RemoteError(f'{name} cannot run deploys: ' + '; '.join(crit) + why)
    with Vault(db, conn).unlock() as v:
        signer_pub, deploy_pub = ensure_keys(v)
        mldsa_pub = None if remove else ensure_pq_key(v)
        if not remove:
            _enrollment_binding(v, addr)   # reject a conflicting manual binding before changing the host
        audit = AuditLog(db, conn, v.audit_key)
        try:
            r = sudo_run(db, conn, addr, lambda _u: remove_script() if remove else setup_script(signer_pub, deploy_pub, mldsa_pub=mldsa_pub),
                         password, admin_user, admin_key)
        except Exception as exc:
            audit.append(actor, 'deploy.remove' if remove else 'deploy.setup', 'failed', name, None, {'error': str(exc)[:500]})
            raise
        port = conn.scalar('SELECT ssh_port FROM hosts WHERE hostname = :h', {'h': name}) or r['port']   # where sudo_run got in
        binding_id = _enrollment_binding(v, addr, remove)
        if remove:
            if binding_id is not None:
                v.unbind(binding_id)
            pqsign.forget(conn, 'deploy', name)
            set_access(conn, name, 'removed', r['output'], actor)
            audit.append(actor, 'deploy.remove', 'ok', name, None, {})
            return {'host': name, 'state': 'removed', 'output': r['output'], 'warning': r.get('warning')}
        if binding_id is None:
            v.bind(DEPLOY_KEY, addr, DEPLOY_USER, port, actions='deploy', priority=50)
        # the setup pinned the twin: from here on this host takes version 2 requests only
        said = SETUP_PQ_RE.findall(r['output'] or '')
        pqsign.record(conn, 'deploy', name, mode=said[-1] if said else None, public=pqsign.public_raw(mldsa_pub) if said else None,
                      capable=said[-1] == 'required' if said else None, runner_version=RUN_VERSION, actor=actor)
        audit.append(actor, 'deploy.setup', 'ok', name, None, {'via': r.get('via'), 'passwordless': r.get('passwordless'),
                                                               'pq_signatures': said[-1] if said else None})
    probe = run(db, name, PROBE, kind='setup', ref='probe', mode='apply', actor=actor, require_ready=False)
    if probe['status'] == 'ok':
        record_pq(conn, name, probe['output'], actor)
    state = 'ready' if probe['status'] == 'ok' else 'failed'
    set_access(conn, name, state, r['output'] + '\n' + probe['output'], actor)
    return {'host': name, 'state': state, 'output': (r['output'] + '\n' + probe['output']).strip(), 'warning': r.get('warning')}


# ── runs ────────────────────────────────────────────────────────────
def run_status(rc: int | None, mode: str, text: str) -> str:
    if rc == REFUSED:
        return 'refused'
    if rc != 0:
        return 'failed'
    return 'incomplete' if mode == 'apply' and UNFINISHED.search(text) else 'ok'


def audit_outcome(status: str) -> str:
    """audit_log takes ok, denied, failed and info only."""
    return {'ok': 'ok', 'refused': 'denied', 'incomplete': 'info', 'cancelled': 'info'}.get(status, 'failed')


def _refusal_alone(text: str) -> bool:
    """Whether the 'Unable to negotiate' line is all text says, blank lines aside (True when there is none). ssh's own key exchange
    fails before the remote side can print anything, and the client stops as soon as it has said so: a refusal with any other output before
    or after it is of an ssh the script started."""
    m = re.search(r'Unable to negotiate with [^\n]*', text or '')
    return not m or not (text[:m.start()].strip() or text[m.end():].strip())


def _ssh_to(text: str, address: str, port: int | None = None) -> bool:
    """Whether the 'Unable to negotiate with HOST port N' in text can be this ssh's to address and port. ssh names the IP it reached,
    so an address that is itself an IP is compared with it; for a name, the refusal must be all that was said (_refusal_alone),
    as a run's output may also hold the refusal of an ssh its script started elsewhere."""
    import ipaddress
    m = re.search(r'Unable to negotiate with (\S+) port (\d+)', text or '')
    if not m:
        return True
    if port and int(m.group(2)) != int(port):
        return False
    try:
        mine = ipaddress.ip_address(str(address).strip('[]'))
    except ValueError:
        return _refusal_alone(text)
    try:
        return ipaddress.ip_address(m.group(1).strip('[]')) == mine
    except ValueError:
        return False


def ssh_failure(text: str, address: str | None = None, port: int | None = None, subject: str | None = None) -> str:
    """Exit 255 means ssh itself failed: say which of the usual reasons this was. text is all ssh said: a refusal over key exchange
    quotes the host's whole offer, and pqpolicy.note_refusal turns it into what to do and records the offer for address, port (and the
    host subject names). The other reasons are read from its last lines, where ssh says them."""
    from . import pqpolicy
    if address and not _ssh_to(text, address, port):
        address = None              # the refusal is of an ssh the script started on the host, to another machine: not this host's offer
    why = (pqpolicy.note_refusal(text, address, port, subject_type='host' if subject else None, subject=subject) if address
           else pqpolicy.explain(text))
    if why:
        return f'\nSSH refused: {why}\n'
    text = '\n'.join(text.splitlines()[-5:])
    if 'REMOTE HOST IDENTIFICATION HAS CHANGED' in text or 'Host key verification failed' in text:
        return ('\nSSH refused: this host presents a different key than the one pinned for it. If it was reinstalled: '
                'storageforge-index hosts rekey <name>, then scan it\n')
    if 'Permission denied' in text:
        return '\nSSH refused the deploy key: run Set up again. If it still fails, check AllowUsers in the host\'s sshd_config\n'
    return '\nSSH failed: the host is unreachable, or storageforge-deploy cannot log in\n'


def _lock(host: str) -> threading.Lock:
    with _locks_guard:
        return _host_locks.setdefault(host, threading.Lock())


def is_running(nonce: str) -> bool:
    with _locks_guard:
        return nonce in _running_nonces


@contextmanager
def _track(nonce: str):
    with _locks_guard:
        _running_nonces.add(nonce)
    try:
        yield
    finally:
        with _locks_guard:
            _running_nonces.discard(nonce)


@contextmanager
def _host_turn(name: str, out: list, save, live=None):
    """One script per host at a time, across every deploy. A wait says so, or the run just looks hung."""
    lock = _lock(name)
    said = False
    while not lock.acquire(timeout=1):
        if live and live.cancelled:
            raise DeployError(f'not run: cancelled by {live.by}')
        if not said:
            said = True
            out.append(f'waiting for another deploy on {name} to end\n')
            save()
    try:
        yield
    finally:
        lock.release()


def run(db: Database, host: str, script: str, args=(), *, kind: str, ref: str | None = None, mode: str = 'report',
        actor: str | None = None, group_id: str | None = None, data=None, timeout: int = 1800,
        require_ready: bool = True, run_id_box: list | None = None, run_id: int | None = None, live=None,
        sign_as: str | None = None, pq: bool | None = None, require_sfnet: bool = False) -> dict:
    """Run one signed script as root on host and record it in deploy_runs. data: bytes or an iterable of byte chunks
    for the script's stdin (after the signed request). Blocks until the script ends. run_id: the queued row this run
    fills in (engine.py). live: the group it belongs to, which may ask to stop it. sign_as: the host's own name, when
    it has not been scanned yet and host is only an address. pq: None signs as the host pinned (version 2 with the ML-DSA twin
    where it pinned it, else version 1); True or False forces one, for the probe of a host set up by hand. require_sfnet: over the storage
    network alone, whatever the host's flag (the lockdown's confirm sequence): with no answer there the run fails, never over the LAN."""
    actor = actor or actor_name()
    group_id = group_id or uuid.uuid4().hex
    conn = db.connect()
    started = int(time.time())
    sha = hashlib.sha256(script.encode()).hexdigest()[:16]
    nonce = secrets.token_hex(16)
    if run_id:
        conn.execute("""UPDATE deploy_runs SET status = 'running', script_sha = :sha, started_at = :t, nonce = :n, timeout_s = :to
                        WHERE run_id = :r""",
                     {'sha': sha, 't': started, 'r': run_id, 'n': nonce, 'to': timeout})
    else:
        run_id = conn.scalar("""INSERT INTO deploy_runs (group_id, host, kind, ref, mode, status, script_sha, actor, started_at, nonce, timeout_s)
                                VALUES (:g, :h, :k, :r, :m, 'running', :sha, :a, :t, :n, :to) RETURNING run_id""",
                             {'g': group_id, 'h': host, 'k': kind, 'r': ref, 'm': mode, 'a': actor, 't': started, 'sha': sha, 'n': nonce,
                              'to': timeout})
    if run_id_box is not None:
        run_id_box.append(run_id)
    out: list[str] = []
    size = [0]
    tail: collections.deque = collections.deque(maxlen=4000)    # what comes after the head the output keeps in full
    unfinished = [False]                                         # a "missing" line seen anywhere, kept or not

    def save(status: str | None = None, rc: int | None = None):
        try:
            late = list(tail)
        except RuntimeError:         # the reader added a line meanwhile; the next save has it
            late = []
        text = ''.join(out) + (('\n… (output cut) …\n' + ''.join(late)) if late else '')
        if len(text) > MAX_OUTPUT:
            text = text[:MAX_OUTPUT // 4] + '\n… (output cut) …\n' + text[-MAX_OUTPUT * 3 // 4:]
        conn.execute('UPDATE deploy_runs SET output = :o' + (', status = :s, exit_code = :c, finished_at = :f' if status else '')
                     + ' WHERE run_id = :id', {'o': text, 's': status, 'c': rc, 'f': int(time.time()), 'id': run_id})

    status, rc = 'failed', None
    try:
        name = canonical(conn, host)
        from .agentmonitor import refusal          # a monitoring-only host is reached through storageforge-agentctl alone (roadmap 11.5)
        if why := refusal(conn, name, 'deploys, change plans, Moves, sends, clone, holds and quarantine'):
            raise DeployError(why)
        if require_ready and not ready(conn, name):
            raise DeployError(f'{name} is not set up for deploys yet (Deploy tab → Set up deploy access)')
        addr = connect_address(conn, name)
        with _track(nonce), _host_turn(name, out, save, live), Vault(db, conn).unlock() as v:
            audit = AuditLog(db, conn, v.audit_key)
            try:
                b = v.resolve(addr, 'deploy')
            except NoBinding as exc:
                raise DeployError(f'{name}: {exc}') from None
            pq_signer, pq_public = _pq_for(v, conn, name, pq)
            req = request(_signer(v), sign_as or name, RUNNER_UPDATE + script, args, machine=_machine(conn, name), nonce=nonce,
                          pq=pq_signer, pq_public=pq_public)
            if isinstance(data, (bytes, bytearray)):
                data = [bytes(data)]
            t = None
            try:
                with ephemeral_agent(v.decrypt_key(b.key_id, 'deploy'), ttl=timeout + 60) as sock:
                    t = hostpaths.open_transport(conn, Transport, host=addr, port=b.port, what='deploy', log=lambda m: out.append(m.strip() + '\n'),
                                                 audit=audit, actor=actor, user=b.user, agent_sock=sock, known_hosts=str(known_hosts_path()),
                                                 isolated=True, subject_type='host', subject=name, require_sfnet=require_sfnet)
                    p = subprocess.Popen(t.argv('storageforge-run'), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, env=child_env())
                    began = len(out)        # what ssh and the run said starts here; a wait for the host's turn came before
                    if live:
                        live.attach(run_id, p)

                    def feed():
                        try:
                            p.stdin.write(req)
                            for chunk in data or ():
                                p.stdin.write(chunk)
                        except (BrokenPipeError, OSError):
                            pass
                        finally:
                            try:
                                p.stdin.close()
                            except OSError:
                                pass
                    threading.Thread(target=feed, daemon=True).start()

                    def drain():
                        for line in iter(p.stdout.readline, b''):
                            s = line.decode('utf-8', 'replace')
                            size[0] += len(s)
                            if UNFINISHED.search(s):
                                unfinished[0] = True
                            if size[0] < MAX_OUTPUT * 4:
                                out.append(s)
                            else:
                                tail.append(s)
                    reader = threading.Thread(target=drain, daemon=True)
                    reader.start()
                    deadline, last = time.time() + timeout, 0.0
                    while reader.is_alive():
                        reader.join(0.5)
                        if time.time() - last > 1:
                            save(); last = time.time()
                        if time.time() > deadline:
                            p.kill(); out.append(f'\nstopped after {timeout} s\n')
                            break
                    rc = p.wait(30)
                    reader.join(5)
                    if tail:
                        out.append('\n… (output cut) …\n')
                        out.extend(tail)
                        tail.clear()
                    record_run_pq(conn, name, nonce, ''.join(out))
            finally:
                if live:
                    live.detach(run_id)
                if t:
                    t.close()
            status = run_status(rc, mode, ''.join(out) + ('\n  missing (in the output that was cut)\n' if unfinished[0] else ''))
            if live and live.cancelled == 'force' and status == 'failed':
                status = 'cancelled'
                out.append(f'\nstopped: cancelled by {live.by}\n')
            elif rc == 255:
                said = ''.join(out[began:])     # a refusal with other output around it is an inner ssh's: said, not recorded on this host
                out.append(ssh_failure(said, addr if _refusal_alone(said) else None, b.port, name))
            audit.append(actor, f'deploy.{kind}', audit_outcome(status), name, b.fingerprint,
                         {'mode': mode, 'ref': ref, 'run': run_id, 'exit': rc, 'args': list(args)})
    except (DeployError, VaultError, ValueError, NoManagementPath) as exc:
        out.append(f'{exc}\n')
    except Exception as exc:                       # never leave a run "running"
        errlog.trace()
        out.append(f'internal error: {type(exc).__name__}: {exc}\n')
    finally:
        if live and live.cancelled and rc is None and status == 'failed':    # stopped while it waited for the host
            status = 'cancelled'
        save(status, rc)
        conn.close()
    return {'run_id': run_id, 'group_id': group_id, 'host': host, 'status': status, 'exit_code': rc, 'output': ''.join(out)}


def run_in_controller(db: Database, host: str, work, *, kind: str, ref: str | None = None, mode: str = 'report', actor: str | None = None,
                      group_id: str | None = None, run_id: int | None = None, live=None, **_) -> dict:
    """A step StorageForge carries out itself, in the controller, not in a signed script on a host (changes.CONTROLLER: a VM made through
    Xen Orchestra's API, CT-09). work(conn, out) appends the lines a script would print and returns its exit code. Recorded in deploy_runs
    and audited as deploy.KIND, as a script's run is, one at a time per host (here the platform connection, api:NAME), so two deploys
    never make the same VM side by side."""
    actor = actor or actor_name()
    group_id = group_id or uuid.uuid4().hex
    conn = db.connect()
    started = int(time.time())
    if run_id:
        conn.execute("UPDATE deploy_runs SET status = 'running', started_at = :t WHERE run_id = :r", {'t': started, 'r': run_id})
    else:
        run_id = conn.scalar("""INSERT INTO deploy_runs (group_id, host, kind, ref, mode, status, actor, started_at)
                                VALUES (:g, :h, :k, :r, :m, 'running', :a, :t) RETURNING run_id""",
                             {'g': group_id, 'h': host, 'k': kind, 'r': ref, 'm': mode, 'a': actor, 't': started})
    out: list[str] = []

    def save(status: str | None = None, rc: int | None = None):
        text = ''.join(out)[-MAX_OUTPUT:]
        conn.execute('UPDATE deploy_runs SET output = :o' + (', status = :s, exit_code = :c, finished_at = :f' if status else '')
                     + ' WHERE run_id = :id', {'o': text, 's': status, 'c': rc, 'f': int(time.time()), 'id': run_id})

    status, rc = 'failed', None
    try:
        with _host_turn(host, out, save, live):
            if live and live.cancelled:
                raise DeployError(f'not run: cancelled by {live.by}')
            rc = work(conn, out)
        status = run_status(rc, mode, ''.join(out))
        with Vault(db, conn).unlock() as v:
            AuditLog(db, conn, v.audit_key).append(actor, f'deploy.{kind}', audit_outcome(status), host, None,
                                                   {'mode': mode, 'ref': ref, 'run': run_id, 'exit': rc, 'where': 'controller'})
    except (DeployError, VaultError, ValueError) as exc:
        out.append(f'{exc}\n')
    except Exception as exc:                       # never leave a run "running"
        errlog.trace()
        out.append(f'internal error: {type(exc).__name__}: {exc}\n')
    finally:
        if live and live.cancelled and rc is None and status == 'failed':
            status = 'cancelled'
        save(status, rc)
        conn.close()
    return {'run_id': run_id, 'group_id': group_id, 'host': host, 'status': status, 'exit_code': rc, 'output': ''.join(out)}


@contextmanager
def raw(db: Database, host: str, script: str, *, kind: str, ref: str | None = None, actor: str | None = None,
        group_id: str | None = None):
    """A signed run whose stdout is handed over raw (a tar stream); its stderr and outcome go to deploy_runs."""
    actor = actor or actor_name()
    conn = db.connect()
    name = canonical(conn, host)
    from .agentmonitor import refusal
    if why := refusal(conn, name, 'deploys, change plans, Moves, sends, clone, holds and quarantine'):
        conn.close()
        raise DeployError(why)
    if not ready(conn, name):
        conn.close()
        raise DeployError(f'{name} is not set up for deploys yet')
    nonce = secrets.token_hex(16)
    run_id = conn.scalar("""INSERT INTO deploy_runs (group_id, host, kind, ref, mode, status, actor, started_at, nonce)
                            VALUES (:g, :h, :k, :r, 'apply', 'running', :a, :t, :n) RETURNING run_id""",
                         {'g': group_id or uuid.uuid4().hex, 'h': name, 'k': kind, 'r': ref, 'a': actor, 't': int(time.time()), 'n': nonce})
    err: list[bytes] = []
    status, rc, t = 'failed', None, None
    try:
        addr = connect_address(conn, name)
        with _track(nonce), _lock(name), Vault(db, conn).unlock() as v:     # one run per host at a time, like run()
            b = v.resolve(addr, 'deploy')
            pq_signer, pq_public = _pq_for(v, conn, name, None)
            req = request(_signer(v), name, RUNNER_UPDATE + script, machine=_machine(conn, name), nonce=nonce, pq=pq_signer, pq_public=pq_public)
            with ephemeral_agent(v.decrypt_key(b.key_id, 'deploy')) as sock:
                t = hostpaths.open_transport(conn, Transport, host=addr, port=b.port, what='deploy', audit=AuditLog(db, conn, v.audit_key), actor=actor,
                                             log=lambda m: err.append((m.strip() + '\n').encode()), user=b.user, agent_sock=sock, known_hosts=str(known_hosts_path()), isolated=True,
                                             subject_type='host', subject=name)
                p = subprocess.Popen(t.argv('storageforge-run'), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, env=child_env())
                p.stdin.write(req)
                p.stdin.close()
                drain = threading.Thread(target=lambda: err.extend(iter(lambda: p.stderr.read(4096), b'')), daemon=True)
                drain.start()
                p.errors = err          # its stderr, complete once the block is left
                try:
                    yield p
                finally:
                    if p.poll() is None:
                        p.stdout.close()
                    rc = p.wait(60)
                    drain.join(5)
                    record_run_pq(conn, name, nonce, b''.join(err).decode('utf-8', 'replace'))
                    if rc == 255:       # ssh itself failed: what to do goes with what it said, as deploy.run does
                        said = b''.join(err).decode('utf-8', 'replace')
                        err.append(ssh_failure(said, addr if _refusal_alone(said) else None, b.port, name).encode())
                status = run_status(rc, 'report', '')
            AuditLog(db, conn, v.audit_key).append(actor, f'deploy.{kind}', audit_outcome(status), name, b.fingerprint,
                                                   {'ref': ref, 'run': run_id, 'exit': rc})
    finally:
        if t:
            t.close()
        conn.execute("""UPDATE deploy_runs SET status = :s, exit_code = :c, output = :o, finished_at = :f
                        WHERE run_id = :id""", {'s': status, 'c': rc, 'o': b''.join(err).decode('utf-8', 'replace')[-MAX_OUTPUT:],
                                               'f': int(time.time()), 'id': run_id})
        conn.close()


def start_group(db: Database, items: list[dict], actor: str, stop_on_failure: bool = True, after=None, **group) -> str:
    """Run items as one deploy (engine.py); returns the group id to poll."""
    from . import engine
    return engine.start(db, items, actor, stop_on_failure=stop_on_failure, after=after, **group)


def _guard(fn):
    try:
        fn()
    except Exception:
        errlog.trace()


def start_task(db: Database, host: str, kind: str, ref: str | None, actor: str, fn) -> str:
    """fn(group_id) in a background thread: work that can take hours (a restore) must not hold one of the web
    server's few threads. Its runs are recorded under the group id returned here, which the UI polls like a deploy."""
    gid = uuid.uuid4().hex
    conn = db.connect()
    try:      # the task's own row, running until it ends: a poll never takes the group for finished too early
        rid = conn.scalar("""INSERT INTO deploy_runs (group_id, host, kind, ref, mode, status, actor, started_at)
                             VALUES (:g, :h, :k, :r, 'apply', 'running', :a, :t) RETURNING run_id""",
                          {'g': gid, 'h': host, 'k': kind, 'r': ref, 'a': actor, 't': int(time.time())})
    finally:
        conn.close()

    def work():
        try:
            fn(gid)
        except Exception as exc:     # failed before (or between) its runs: the task's row says why
            errlog.trace()
            c = db.connect()
            try:
                c.execute("""UPDATE deploy_runs SET status = 'failed', output = :o, finished_at = :t WHERE run_id = :r""",
                          {'o': str(exc)[-MAX_OUTPUT:], 't': int(time.time()), 'r': rid})
            finally:
                c.close()
            return
        c = db.connect()
        try:      # its runs tell how it went
            c.execute('DELETE FROM deploy_runs WHERE run_id = :r', {'r': rid})
        finally:
            c.close()
    threading.Thread(target=lambda: _guard(work), name=f'task-{gid[:8]}', daemon=True).start()
    return gid


def group(conn, gid: str) -> list[dict]:
    return conn.dicts("""SELECT run_id, host, kind, ref, mode, status, exit_code, output, actor, started_at, finished_at, phase,
                                 nonce, host_state, host_exit, confirmed_at
                          FROM deploy_runs WHERE group_id = :g ORDER BY run_id""", {'g': gid})


def history(conn, host: str | None = None, limit: int = 50) -> list[dict]:
    return conn.dicts(f"""SELECT run_id, group_id, host, kind, ref, mode, status, exit_code, actor, started_at, finished_at,
                                  nonce, host_state, host_exit, confirmed_at
                           FROM deploy_runs {'WHERE host = :h' if host else ''} ORDER BY run_id DESC LIMIT :l""",
                      {'h': host, 'l': limit})


def output(conn, run_id: int) -> dict:
    row = conn.one("""SELECT run_id, host, kind, ref, mode, status, exit_code, output, nonce, host_state, host_exit, confirmed_at
                      FROM deploy_runs WHERE run_id = :r""", {'r': run_id})
    if not row:
        raise LookupError(f'no deploy run {run_id}')
    return row


def forget_deployed(conn, host: str, kind: str, ref: str | None = None):
    """The host's mark for one unit of this kind gone, or for every unit of the kind when ref is None."""
    if ref is None:
        conn.execute('DELETE FROM deployed WHERE host = :h AND kind = :k', {'h': host, 'k': kind})
    else:
        conn.execute('DELETE FROM deployed WHERE host = :h AND kind = :k AND ref = :r', {'h': host, 'k': kind, 'r': ref})


@contextmanager
def hook_conn(db: Database):
    """A connection of its own for an after-deploy hook (on_ok), closed whatever the hook does."""
    c = db.connect()
    try:
        yield c
    finally:
        c.close()


def mark_deployed(conn, host: str, kind: str, ref: str, deploy_hash: str, detail: dict, actor: str):
    from . import pqallow
    forget_deployed(conn, host, kind, ref)
    conn.execute("""INSERT INTO deployed (host, kind, ref, deploy_hash, detail_json, deployed_at, deployed_by)
                    VALUES (:h, :k, :r, :d, :j, :t, :a)""",
                 {'h': host, 'k': kind, 'r': ref, 'd': deploy_hash, 'j': json.dumps(detail), 't': int(time.time()), 'a': actor})
    # installed again, and seen to succeed: what an earlier version installed under this name is replaced (pqallow.legacy). A jobs
    # plan writes storageforge-job, and with it every job conf on the host: every job marker there goes. A change plan's marker is its
    # restore tests' timers, which only a run of its script that wrote or took off each of them replaces (pqallow.legacy_cover): a plan
    # applied without one, or a step the controller carries out, leaves the old timer where it is
    if kind != 'changes':
        pqallow.legacy_clear(conn, host, kind, None if kind == 'jobs' else ref)


def finished_at(marks: list[dict], ref: str, digest: str) -> int | None:
    """When this version of a plan last finished on all its hosts (their list is in each mark's detail), if it has."""
    done = [d for d in marks if d['ref'] == ref and d['hash'] == digest]
    if not done or not set(done[0]['detail'].get('hosts') or ()) <= {d['host'] for d in done}:
        return None
    return max(d['at'] for d in done)


def deployed(conn, host: str | None = None, kind: str | None = None) -> list[dict]:
    where = ' AND '.join(x for x, on in (('host = :h', host), ('kind = :k', kind)) if on)
    rows = conn.all(f"""SELECT host, kind, ref, deploy_hash, detail_json, deployed_at, deployed_by FROM deployed
                        {'WHERE ' + where if where else ''} ORDER BY host, kind, ref""", {'h': host, 'k': kind})
    return [{'host': h, 'kind': k, 'ref': r, 'hash': d, 'detail': json.loads(j or '{}'), 'at': t, 'by': by}
            for h, k, r, d, j, t, by in rows]


def adopt(db, conn, host: str, actor: str | None = None) -> dict:
    """After the setup script was run by hand: bind the deploy key to the host and prove a signed run works."""
    from .scriptkit import host_name
    actor = actor or actor_name()
    host = host_name(host, 'the host')            # one host: never a glob, a CIDR or something ssh reads as an option
    name, addr = canonical(conn, host), connect_address(conn, host)
    port = conn.scalar('SELECT ssh_port FROM hosts WHERE hostname = :h', {'h': name}) or 22
    made = None
    with Vault(db, conn).unlock() as v:
        ensure_keys(v)
        ensure_pq_key(v)
        if _enrollment_binding(v, addr) is None:
            made = v.bind(DEPLOY_KEY, addr, DEPLOY_USER, port, actions='deploy', priority=50)
    # The setup that was run by hand may be this version's, which pinned the ML-DSA twin and takes version 2 alone, or an older
    # one, whose runner knows only version 1 and refuses version 2 before reading further. Version 2 first; the probe reads back
    # what the host pinned either way.
    probe = run(db, name, PROBE, kind='setup', ref='probe', mode='apply', actor=actor, require_ready=False, pq=True)
    if probe['status'] == 'refused' and 'not a StorageForge request' in probe['output']:
        probe = run(db, name, PROBE, kind='setup', ref='probe', mode='apply', actor=actor, require_ready=False, pq=False)
    if probe['status'] == 'ok':
        record_pq(conn, name, probe['output'], actor)
    state = 'ready' if probe['status'] == 'ok' else 'failed'
    if state == 'failed' and made:      # not set up after all: no deploy key left pointing at it
        with Vault(db, conn).unlock() as v:
            v.unbind(made)
    set_access(conn, name, state, probe['output'], actor)
    return {'host': name, 'state': state, 'output': probe['output']}
