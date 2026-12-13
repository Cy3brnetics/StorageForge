"""The controller's side of the optional agent (roadmap section 11.1; the programs are agent/, in Rust; docs/agent.md).

    controller ──signed deploy, once──► host: the setup script, with storageforge-agentctl on its stdin
        accounts sfagent (the agent) and storageforge-agentctl (who manages it), one sudoers line, the controller's key pinned
    controller ──ssh storageforge-agentctl@host──► sudo -n /usr/local/sbin/storageforge-agentctl   (whatever ssh asks for)
        a signed request on stdin: preflight, enroll, apply, start, stop, restart, status, remove, check, wipe. One line of JSON
        comes back. check and wipe are wipe and stop from outside (agentguard.py, roadmap 11.3).
    vault: storageforge-agentctl       (ed25519) logs in as storageforge-agentctl, which can start nothing but that program
    vault: storageforge-agent-signing  (ed25519) signs each request and each host's manifest, in two namespaces
    vault: storageforge-agent-signing-mldsa87 (ML-DSA-87) signs them too, for a host whose controller signers pinned it (pqsign.py)
    no key here signs code: plugins and the agent's image are signed by the release key (or an operator's own, kept off the
    controller), and the controller only carries those signatures

SSH stays the base. The agent is switched on per host and is off unless someone switched it on; a host without it keeps every
feature. Setting it up goes through the deploy access the host already has, which is the pinned SSH connection, and the agent's
public key is read back over that same connection and pinned here. From then on only that key is the agent of that host.

The agent has an ML-DSA-87 key beside its Ed25519 one (agent/src/batchsig.rs), and signs every batch with both. storageforge-agentctl
hands its public half back in the same answers, enroll and apply, and it is pinned in agents.mldsa_key at the same moment as the
Ed25519 key, or on the first apply of an agent enrolled before it had one (learn_mldsa). Until it is pinned the receiver refuses the
agent's batches; a key that comes back other than the pinned one waits in agents.mldsa_pending until an admin accepts it, by its
fingerprint (accept_mldsa), and batches signed with it are refused meanwhile.

An apply never replaces storageforge-agentctl: only the setup does. A host set up before post-quantum signatures still runs the
storageforge-agentctl of then, which checks Ed25519 alone and reports no ML-DSA-87 key, so apply refuses it (old_agentctl) and the
action is setup_again: the setup run again in place through deploy access (or by hand on a monitoring-only host, then
agentmonitor.adopt_again with the line it printed), which installs the new program and pins the controller's twin, then the agent's
plugins applied again, which pins the agent's key. The agent keeps its identity throughout. As the setup pins the twin it decides about
the manifest on the host by its digest, so that nothing there stands behind signers that refuse it: this controller's own copy is
signed again (in_force_copy, resigned_in_force), anything else is set aside and the agent runs nothing until a manifest is applied,
and the controller follows what it says (setup_outcome, adopt_outcome, finish_setup_again).

What is built here is the lifecycle, enrollment, and what the tunnel needs from the web app's side: `apply` names the receiver the
agent dials (its address and its key, which the host pins) in the signed request, and leaves the signed manifest and the signed
plugin descriptors in agent_deliveries, where the receiver (agentreceiver.py, a process of its own) hands them to the agent at the
start of every session. The web app never speaks to an agent: it signs, and the agent checks.

Everything a host answers is a claim. It is read as one line of JSON of limited size, every field is checked for its shape before
it is stored, the fingerprint of the agent's key is worked out here and never taken from the answer, and text from a host
reaches a page only through the UI's own escaping.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import shlex
import subprocess
import time
from pathlib import Path


from . import agenttunnel, agentwatch, deploy, errlog, hostpaths, names, pqsign
from .db import Database
from .remote import REFUSE_APPLIANCE, Transport, child_env
from .runner import connect_address, ephemeral_agent, known_hosts_path
from .sshwire import fingerprint_of_line
from .vault import AuditLog, Vault, VaultError, actor_name

SIGNING_KEY = 'storageforge-agent-signing'
PQ_KEY = pqsign.twin_name(SIGNING_KEY)           # its ML-DSA-87 twin: storageforge-agent-signing-mldsa87
LOGIN_KEY = 'storageforge-agentctl'
MANAGER = 'storageforge-agentctl'               # the account that manages the agent over SSH; never in docker, lxd or incus-admin
AGENT_USER = 'sfagent'                          # the account the agent runs as
AGENTCTL = '/usr/local/sbin/storageforge-agentctl'
NS_REQUEST = 'storageforge-agentctl'
NS_MANIFEST = 'storageforge-agent-manifest'
ROOT_GROUPS = ('docker', 'lxd', 'incus-admin')   # root on a host by another name
RUNTIMES = ('docker', 'podman-rootless', 'podman', 'lxc', 'incus', 'pct')
OPS = ('preflight', 'enroll', 'apply', 'start', 'stop', 'restart', 'status', 'remove', 'check', 'wipe', 'console-open', 'console-close')
STATES = ('off', 'on', 'needs-podman', 'running', 'stopped', 'removed', 'failed', 'wiped')
MAX_REPLY = 64 * 1024
MAX_RELEASE_SIGNATURE = pqsign.MAX_TEXT         # a release signature with its ML-DSA block is about 10 KiB; the agent reads up to 16
ADOPT_PQ_RE = re.compile(r'storageforge-agent-adopt \S+ .*\bmldsa87=([0-9a-f]{64})\b')
REFUSED = 97                                    # storageforge-agentctl's exit code for a request it would not act on
IMAGE_RE = re.compile(r'[a-z0-9][a-z0-9._:/-]{0,199}@sha256:[0-9a-f]{64}')
PUBLIC_RE = re.compile(r'ssh-ed25519 ([A-Za-z0-9+/]{68}) storageforge-agent')
MACHINE_RE = names.HEX32
PODMAN_NOTICE = ('This host has no container runtime. The agent needs one, so Podman will be installed with the host\'s own package '
                 'manager, and the agent will run under it without root. Nothing is installed until you say so: start the '
                 'install again with Podman allowed.')


class AgentError(RuntimeError):
    """Something the agent's setup could not do. code is storageforge-agentctl's own word for it where it gave one. manifest: what
    setting the agent up again did to the manifest on the host before it went wrong, and resigned: the copy the controller signed
    again for it (resigned_in_force), both for the audit log (finish_setup_again)."""

    def __init__(self, text: str, code: str | None = None, manifest: dict | None = None, resigned: dict | None = None):
        super().__init__(text)
        self.code = code
        self.manifest = manifest
        self.resigned = resigned


# ── what goes on the host ───────────────────────────────────────────
# No apostrophes: the script text is checked for values that could end a quoted word. The values put in are the quoted ones below.
# The program arrives on stdin (a signed deploy) or is named as the first argument (by hand), and is installed only when it is the
# one this script was written for, by size and sha256.
SETUP = r"""set -euo pipefail
export LC_ALL=C
R=
if ((EUID != 0)); then     # only the unit tests, which give it a folder to treat as /: as root neither variable is read
  R=${STORAGEFORGE_AGENT_SETUP_ROOT:?this setup runs as root}
else
  export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi
%(refuse)s
M=%(manager)s A=%(agent)s BIN=%(agentctl)s
SIZE=%(size)s SHA=%(sha)s ACCEPT=%(accept)s
refuse() { local code=$1; shift; echo "refused: $*" >&2; exit "$code"; }
own() { if ((EUID == 0)); then chown "$@"; fi; }
# Not a pipe into grep -q: grep stops at the first match, the writer is then killed by SIGPIPE, and pipefail makes that a failure
in_group() { local g; for g in $(id -nG "$1" 2>/dev/null); do [[ $g == "$2" ]] && return 0; done; return 1; }
for c in useradd usermod install sha256sum visudo id mktemp head wc; do
  command -v "$c" >/dev/null 2>&1 || { echo "$c is missing: the agent needs a full userland and sudo (on Alpine: apk add shadow coreutils sudo)" >&2; exit 3; }
done
# The user that manages the agent must not hold a runtime by another road: these groups are root on this host, and then the one
# sudoers line below limits nothing. Checked before anything is made.
for u in "$M" "$A"; do
  if id "$u" >/dev/null 2>&1; then
    for g in %(root_groups)s; do
      if in_group "$u" "$g"; then
        refuse 5 "$u is in the $g group, which is root on this host. Take it out of that group (gpasswd -d $u $g) and set the agent up again"
      fi
    done
  fi
done
if id "$A" >/dev/null 2>&1; then
  for g in sudo wheel admin root; do
    if in_group "$A" "$g"; then refuse 5 "$A is in the $g group. The agent runs as an account that can become nothing else"; fi
  done
fi
tmp=$(mktemp)
trap "rm -f \"$tmp\"" EXIT
if [[ -n ${1:-} ]]; then head -c $((SIZE + 1)) -- "$1" >"$tmp"; else head -c $((SIZE + 1)) >"$tmp"; fi
[[ $(wc -c <"$tmp") -eq $SIZE ]] || refuse 6 "the program that arrived is not the size this setup was written for"
[[ $(sha256sum <"$tmp" | cut -c1-64) == "$SHA" ]] || refuse 6 "the program that arrived is not the one this setup was written for"
# the pinned controller: a key that changes is taken only when a person said so. Its Ed25519 line comes first; an ML-DSA-87 line of
# the same controller after it, where none was pinned before, is an addition and no change of key. Taking one away is a change.
signers=$R/etc/storageforge-agent/controller_signers
first=%(signers)s pq=%(pq_signer)s
line=$first
if [[ -n $pq ]]; then line=$(printf "%%s\n%%s" "$first" "$pq"); fi
if [[ -s $signers && $(cat "$signers") != "$line" && $(cat "$signers") != "$first" && $ACCEPT != yes ]]; then
  refuse 7 "this host has another controller pinned for its agent. A key that changes is taken only when a person accepts it: set the agent up again with the new key accepted, or remove the agent first"
fi
# the manifest on the host is decided about below, where the twin is pinned: something there that is not a plain file is not decided about
mdir=$R/var/lib/storageforge-agent/manifest pdir=$R/var/lib/storageforge-agent/state/plugins
if [[ -n $pq && ( -L $mdir/manifest.json || ( -e $mdir/manifest.json && ! -f $mdir/manifest.json ) ) ]]; then
  refuse 8 "$mdir/manifest.json is not a plain file, and the agent takes that for tampering: nothing was changed. Look at the host, take it away, and run the setup again"
fi
nologin=/usr/sbin/nologin; [[ -x $nologin ]] || nologin=/sbin/nologin
if ! id "$A" >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/storageforge-agent/home --shell "$nologin" --comment "StorageForge agent" "$A"
  echo "created user $A"
fi
if ! id "$M" >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/storageforge-agent/ctl-home --shell /bin/sh --comment "StorageForge agent control" "$M"
  echo "created user $M"
fi
usermod -p "*" "$M"            # no password, but not locked: sshd without PAM refuses key logins to locked accounts
install -d -m 0755 "$R/etc/storageforge-agent" "$R/var/lib/storageforge-agent" "$R/var/lib/storageforge-agent/manifest" "$R/usr/local/sbin"
install -d -m 0700 "$R/var/lib/storageforge-agent/ctl" "$R/var/lib/storageforge-agent/state" "$R/var/lib/storageforge-agent/home"
install -d -m 0755 "$R/var/lib/storageforge-agent/ctl-home" "$R/var/lib/storageforge-agent/ctl-home/.ssh"
own root:root "$R/etc/storageforge-agent" "$R/var/lib/storageforge-agent" "$R/var/lib/storageforge-agent/manifest" "$R/var/lib/storageforge-agent/ctl" \
  "$R/var/lib/storageforge-agent/ctl-home" "$R/var/lib/storageforge-agent/ctl-home/.ssh"
own "$A:$A" "$R/var/lib/storageforge-agent/state" "$R/var/lib/storageforge-agent/home"
printf "%%s\n" "$line" >"$signers.new"
chmod 0644 "$signers.new"; own root:root "$signers.new"
# With the twin pinned, storageforge-agentctl and the agent take no manifest without both signatures, and one signed before would be
# refused at the next start and by the check from outside, which wipes an agent on any finding. So the manifest on the host is decided
# by its digest, and the outcome said in one line the controller reads (and as manifest= in the adopt line):
#   signed-again SHA       the very bytes this controller holds and checked (msha), signed again with both keys and put beside them:
#                          the same manifest, so the same counter and digest, and nothing new is said
#   set-aside SHA COUNTER  another manifest: moved aside under names nothing reads, kept for the record, with the files of the plugins
#                          it names, so the agent is enrolled with no manifest, as Install leaves it before the first apply. Its counter
#                          stays in the record the agent keeps of the last manifest taken, and the next apply, signed with a higher one, is taken
#   none                   no manifest here
msha=%(manifest_sha)s msig=%(manifest_sig)s mout=
if [[ -n $pq && -f $mdir/manifest.json ]]; then
  have=$(sha256sum <"$mdir/manifest.json" | cut -c1-64)
  if [[ -n $msig && $have == "$msha" ]]; then
    printf "%%s" "$msig" >"$mdir/manifest.json.sig.new"
    chmod 0644 "$mdir/manifest.json.sig.new"; own root:root "$mdir/manifest.json.sig.new"
    mout="signed-again $have"
  else
    count=$(head -c 65536 "$mdir/manifest.json" | grep -oE "\"counter\":[0-9]+" | head -n 1 | cut -d: -f2 || true)
    [[ $count =~ ^[0-9]{1,18}$ ]] || count=-
    # A plugin whose files are not there is one still to arrive, never tampering; a plugin file with no manifest to name it is. So the
    # files of the plugins it names go first, descriptor first, then the manifest, then its signature (a manifest without one is tampering)
    if [[ -d $pdir && ! -L $pdir ]]; then
      head -c 65536 "$mdir/manifest.json" | grep -oE "\"name\":\"[a-z][a-z0-9-]{0,31}\"" | cut -d\" -f4 | while read -r p; do
        rm -f "$pdir/$p.plugin.json" "$pdir/$p.plugin.json.new" "$pdir/$p.plugin.sig" "$pdir/$p.plugin.sig.new" "$pdir/$p.plugin" "$pdir/$p.plugin.new"
      done || true
    fi
    mv -f "$mdir/manifest.json" "$mdir/manifest.json.before-setup-again"
    if [[ -e $mdir/manifest.json.sig ]]; then mv -f "$mdir/manifest.json.sig" "$mdir/manifest.json.before-setup-again.sig"; fi
    mout="set-aside $have $count"
  fi
elif [[ -n $pq ]]; then
  mout=none
fi
mv "$signers.new" "$signers"
if [[ $mout == signed-again* ]]; then mv "$mdir/manifest.json.sig.new" "$mdir/manifest.json.sig"; fi
if [[ -n $mout ]]; then echo "storageforge-agent-manifest: $mout"; fi
install -m 0755 "$tmp" "$R$BIN.new"
own root:root "$R$BIN.new"; mv "$R$BIN.new" "$R$BIN"
# the key that logs in can start storageforge-agentctl and nothing else, whatever ssh asks for
keys=$R/var/lib/storageforge-agent/ctl-home/.ssh/authorized_keys
printf "restrict,command=\"sudo -n %%s\" %%s\n" "$BIN" %(login)s >"$keys.new"
chmod 0644 "$keys.new"; own root:root "$keys.new"; mv "$keys.new" "$keys"
# the one sudoers line: this program, with no arguments, and nothing else
sudo_tmp=$(mktemp)
printf "%%s ALL=(root) NOPASSWD: %%s \"\"\n" "$M" "$BIN" >"$sudo_tmp"
visudo -cf "$sudo_tmp" >/dev/null || { rm -f "$sudo_tmp"; echo "visudo rejected the sudoers rule" >&2; exit 4; }
[[ -d $R/etc/sudoers.d ]] || install -d -m 0750 "$R/etc/sudoers.d"
install -m 0440 "$sudo_tmp" "$R/etc/sudoers.d/storageforge-agentctl"
own root:root "$R/etc/sudoers.d/storageforge-agentctl"
rm -f "$sudo_tmp"
found=
for c in docker podman pct incus lxc-create; do if command -v "$c" >/dev/null 2>&1; then found="$found $c"; fi; done
echo "runtimes:${found:- none}"
echo "the agent can be enrolled: $M may only run $BIN, and that takes only requests this controller signed"
# what a host with no SSH access for the controller is adopted with: its machine id and its SSH host key, pasted by an admin
mid=$(head -c 64 "$R/etc/machine-id" 2>/dev/null | tr -cd 0-9a-f || true)
hk=$(head -n 1 "$R/etc/ssh/ssh_host_ed25519_key.pub" 2>/dev/null | cut -d " " -f 1,2 || true)
echo "storageforge-agent-adopt ${mid:-none} ${hk:-none}%(pq_mark)s${mout:+ manifest=${mout// /:}}"
"""

REMOVE = r"""set -euo pipefail
export LC_ALL=C
R=
if ((EUID != 0)); then R=${STORAGEFORGE_AGENT_SETUP_ROOT:?this runs as root}; else export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; fi
M=%(manager)s A=%(agent)s BIN=%(agentctl)s
rm -f "$R/etc/sudoers.d/storageforge-agentctl" "$R$BIN"
for u in "$M" "$A"; do
  if id "$u" >/dev/null 2>&1; then
    # a login outlives its request by a moment, and userdel refuses while a process of the account is alive
    for _ in 1 2 3 4 5; do pgrep -u "$u" >/dev/null 2>&1 || break; sleep 1; done
    pkill -KILL -u "$u" 2>/dev/null || true
    if command -v loginctl >/dev/null 2>&1; then loginctl disable-linger "$u" 2>/dev/null || true; fi
    userdel "$u" 2>/dev/null || true
  fi
done
rm -rf "$R/etc/storageforge-agent" "$R/var/lib/storageforge-agent"
echo "the agent and everything set up for it are gone from this host"
"""


def signers_line(signing_pub: str) -> str:
    """The controller's key as the host pins it: the one key requests and manifests are checked against, each in its namespace."""
    return f'controller namespaces="{NS_REQUEST},{NS_MANIFEST}" ' + ' '.join(signing_pub.split()[:2])


def signers_text(signing_pub: str, mldsa_pub: str | None) -> str:
    """controller_signers as the setup writes it: the Ed25519 line, then the ML-DSA-87 twin's line in the same namespaces when there
    is one. With both, storageforge-agentctl and the agent take a request or a manifest only with both signatures."""
    pq = [pqsign.signer_line('controller', (NS_REQUEST, NS_MANIFEST), mldsa_pub)] if mldsa_pub else []
    return '\n'.join([signers_line(signing_pub)] + pq)


def knows_mldsa(program: bytes) -> bool:
    """Whether this storageforge-agentctl reads mldsa87 signer lines and ML-DSA blocks. One built before them refuses a signers file
    with such a line, and a signature over 4 KiB: its host is set up with the Ed25519 line alone, and listed to be set up again."""
    return b'STORAGEFORGE-MLDSA87-V1' in program or b'BEGIN STORAGEFORGE MLDSA87 SIGNATURE' in program


def setup_script(signing_pub: str, login_pub: str, program: bytes, accept_new_key: bool = False, *, mldsa_pub: str | None,
                 in_force: tuple[str, str] | None = None) -> str:
    """mldsa_pub: the public line of the signing key's ML-DSA-87 twin (ensure_pq_key), pinned beside it where the program reads it.
    Where it is pinned, the setup decides about the manifest on the host by its digest and says the outcome (MANIFEST_LINE): in_force,
    the sha256 of this controller's own copy of it and that copy signed again with both keys (resigned_in_force), is put beside the
    very bytes it was made for, and any other manifest is set aside, so that the host is never left with a manifest the new signers
    refuse."""
    q = shlex.quote
    pq = mldsa_pub if mldsa_pub and knows_mldsa(program) else None
    manifest_sha, manifest_sig = in_force if pq and in_force else ('', '')
    return SETUP % {'refuse': REFUSE_APPLIANCE, 'manager': q(MANAGER), 'agent': q(AGENT_USER), 'agentctl': q(AGENTCTL),
                    'size': q(str(len(program))), 'sha': q(hashlib.sha256(program).hexdigest()), 'accept': q('yes' if accept_new_key else 'no'),
                    'root_groups': ' '.join(q(g) for g in ROOT_GROUPS), 'signers': q(signers_line(signing_pub)),
                    'pq_signer': q(signers_text(signing_pub, pq).partition('\n')[2]),
                    'login': q(' '.join(login_pub.split()[:2]) + ' storageforge:agentctl'),
                    'pq_mark': f' mldsa87={pqsign.sha256_hex(pq)}' if pq else '', 'manifest_sha': q(manifest_sha), 'manifest_sig': q(manifest_sig)}


def in_force_copy(vault: Vault, conn, name: str) -> dict | None:
    """This controller's own copy of the manifest an enrolled host runs, the one kept in agent_deliveries, taken by its own digest (it
    may be ahead of agents.manifest_sha: a controller stopped between the two writes of an apply). It is one only when its stored
    signature verifies as this controller's own over those bytes, in the manifest namespace, with the agent signing key (Ed25519 alone,
    as v0.6.11 signed it, or with the ML-DSA-87 twin beside it), and it names the agent pinned for the host and the host's machine id.
    {'sha', 'counter', 'text'}, or None: anything else is no copy to sign again, which is no error (the setup sets aside whatever
    manifest the host holds instead)."""
    row = get(conn, name)
    held = conn.all('SELECT manifest, signature FROM agent_deliveries WHERE host = :h', {'h': name})
    machine = deploy._machine(conn, name)
    if not row or not row['fingerprint'] or not held or not held[0][0] or not held[0][1] or not machine:
        return None
    text, signature = held[0]
    try:
        body = json.loads(text)
    except ValueError:
        return None
    counter = body.get('counter') if isinstance(body, dict) else None
    if not isinstance(body, dict) or body.get('agent') != row['fingerprint'] or body.get('machine') != machine \
            or not isinstance(counter, int) or isinstance(counter, bool) or counter < 1:
        return None
    try:
        twin = pqsign.twin_public(conn, SIGNING_KEY) if pqsign.split(signature).pq else None
        pqsign.verify(text.encode(), signature, signers_text(vault.public_key(SIGNING_KEY), twin), NS_MANIFEST, 'controller')
    except (pqsign.PQSignError, VaultError, ValueError):
        return None
    return {'sha': hashlib.sha256(text.encode()).hexdigest(), 'counter': counter, 'text': text}


def resigned_in_force(vault: Vault, conn, name: str) -> dict | None:
    """This controller's own copy of the manifest an enrolled host runs (in_force_copy) signed again with the signing key and its
    ML-DSA-87 twin, for the setup to put beside those very bytes as it pins the twin (setup_script's in_force): {'sha', 'counter',
    'signature'}, or None when there is no such copy. The controller signs the bytes it signed before, so nothing new is said by it."""
    copy = in_force_copy(vault, conn, name)
    if copy is None:
        return None
    line = pqsign.twin_public(conn, SIGNING_KEY)
    try:
        signature = pqsign.hybrid(_signer(vault), pqsign.twin_signer(vault, SIGNING_KEY), copy['text'].encode(), NS_MANIFEST, pqsign.public_raw(line))
    except pqsign.PQSignError as exc:
        raise AgentError(f'the manifest {name} runs could not be signed again with {PQ_KEY} ({exc}): nothing was run, and the agent is as it '
                         'was. Set it up again once the key signs') from None
    return {'sha': copy['sha'], 'counter': copy['counter'], 'signature': signature}


# What the setup says became of the manifest on the host (SETUP): its line in the setup's output, and the same words joined with colons
# as manifest= in the storageforge-agent-adopt line, which is all an admin pastes from a setup run by hand. Input from another machine.
MANIFEST_LINE = 'storageforge-agent-manifest: '
SET_ASIDE = 'manifest.json.before-setup-again'
_SHA_RE = re.compile(r'[0-9a-f]{64}')


def _outcome(words: str) -> dict | None:
    """'signed-again SHA', 'set-aside SHA COUNTER' (COUNTER '-' when the manifest named none) or 'none', as {'outcome', 'sha256',
    'counter'}; None for anything else."""
    w = words.split(' ')
    if w == ['none']:
        return {'outcome': 'none', 'sha256': None, 'counter': None}
    if len(w) == 2 and w[0] == 'signed-again' and _SHA_RE.fullmatch(w[1]):
        return {'outcome': 'signed-again', 'sha256': w[1], 'counter': None}
    if len(w) == 3 and w[0] == 'set-aside' and _SHA_RE.fullmatch(w[1]) and (w[2] == '-' or re.fullmatch(r'[0-9]{1,18}', w[2])):
        return {'outcome': 'set-aside', 'sha256': w[1], 'counter': None if w[2] == '-' else int(w[2])}
    return None


def setup_outcome(output: str | None) -> dict | None:
    """The outcome from the setup's output: exactly one line that begins MANIFEST_LINE, and nothing else on it."""
    lines = [line for line in (output or '').splitlines() if line.startswith(MANIFEST_LINE)]
    return _outcome(lines[0][len(MANIFEST_LINE):]) if len(lines) == 1 else None


def adopt_outcome(text: str | None) -> dict | None:
    """The outcome from the storageforge-agent-adopt line an admin pasted (its last such line): exactly one manifest= field on it."""
    lines = [line for line in (text or '').splitlines() if line.strip().startswith('storageforge-agent-adopt ')]
    fields = [w for w in lines[-1].split() if w.startswith('manifest=')] if lines else []
    return _outcome(fields[0][len('manifest='):].replace(':', ' ')) if len(fields) == 1 else None


def record_pq(conn, name: str, text: str, actor: str) -> dict | None:
    """Record what the setup pinned in the host's controller signers, from the adopt line it printed (in text: the setup's output, or
    the line an admin pasted): the ML-DSA twin when the line names it and it is this vault's twin, else Ed25519 alone."""
    found = ADOPT_PQ_RE.findall(text or '')
    twin = pqsign.twin_public(conn, SIGNING_KEY)
    key = found[-1] if found and twin and found[-1] == pqsign.sha256_hex(twin) else None
    pqsign.record(conn, 'agent', name, mode='required' if key else None, public=key, actor=actor)
    return pqsign.pinned(conn, 'agent', name)


def pq_flagged(conn) -> list[dict]:
    """Agent hosts whose requests and manifests are signed with Ed25519 alone, each with what to do (the crypto inventory)."""
    return [r for r in pqsign.verifiers(conn) if r['kind'] == 'agent' and r['setup_again']]


# What to do about a host whose storageforge-agentctl predates ML-DSA-87, in the words every place that says it uses
SETUP_AGAIN_HOW = ('Set up again on its line under Keys → Agents, or storageforge-index agent setup-again {host}; on a monitoring-only host, '
                   'run the setup by hand and paste the line it prints into Set up again')


def old_agentctl(conn, name: str) -> bool:
    """Whether the host's storageforge-agentctl was set up before post-quantum signatures: its controller signers pinned no ML-DSA-87
    key, the same test pqsign.verifiers flags 'setup-again' by (the inventory's). Such a program checks the Ed25519 signature alone,
    refuses one over 4 KiB (an image signed with the release key's ML-DSA block), and reports no ML-DSA-87 key of the agent's, so
    an apply could never pin one: only the setup replaces it (setup_again)."""
    return pqsign.pinned(conn, 'agent', name) is None


def old_agentctl_refusal(name: str) -> str:
    return (f'{name} runs a storageforge-agentctl set up before post-quantum signatures: it pinned the controller\'s Ed25519 key alone '
            'and reports no ML-DSA-87 key of the agent\'s, so nothing is applied to it. Set the agent up again first ('
            + SETUP_AGAIN_HOW.format(host=name) + '): it stays enrolled with its keys, gets the new storageforge-agentctl, and has its '
            'plugins applied again')


def remove_script() -> str:
    q = shlex.quote
    return REMOVE % {'manager': q(MANAGER), 'agent': q(AGENT_USER), 'agentctl': q(AGENTCTL)}


# ── keys and signatures ─────────────────────────────────────────────
def ensure_keys(vault: Vault) -> tuple[str, str]:
    """The signing and login keys, made on first use. Returns their public lines."""
    have = {k['name'] for k in vault.list_keys()}
    if SIGNING_KEY not in have:
        vault.generate_key(SIGNING_KEY, comment='storageforge:agent-signing')
    if LOGIN_KEY not in have:
        vault.generate_key(LOGIN_KEY, comment='storageforge:agentctl')
    return vault.public_key(SIGNING_KEY), vault.public_key(LOGIN_KEY)


def ensure_pq_key(vault: Vault) -> str:
    """The signing key's ML-DSA-87 twin, made on first use. Returns its public line."""
    return pqsign.ensure_twin(vault, SIGNING_KEY, comment='storageforge:agent-signing-mldsa87')


def _signer(vault: Vault):
    kid = vault.conn.scalar('SELECT key_id FROM ssh_keys WHERE name = :n', {'n': SIGNING_KEY})
    if kid is None:
        raise AgentError('no agent signing key yet: set the agent up on a host first')
    return vault.signing_key(kid)        # with the enclave it signs inside it: sshsig needs only public_key() and sign()


def _pq_signer(vault: Vault, conn, name: str):
    """(signer, public key) of the ML-DSA twin for a host whose controller signers pinned it, else (None, None): Ed25519 alone."""
    row = pqsign.pinned(conn, 'agent', name)
    if not row:
        return None, None
    line = pqsign.twin_public(conn, SIGNING_KEY)
    if not line or pqsign.sha256_hex(line) != row['mldsa_sha256']:
        raise AgentError(f'{name} pinned another ML-DSA-87 key than {PQ_KEY} in this vault, and takes nothing signed without it: '
                         'set the agent up again with the new key accepted')
    try:
        return pqsign.twin_signer(vault, SIGNING_KEY), pqsign.public_raw(line)
    except pqsign.PQSignError as exc:
        raise AgentError(str(exc)) from None


def _sign(signer, data: bytes, namespace: str, pq=None, pq_public: bytes | None = None) -> str:
    return deploy.sshsig(signer, data, namespace) if pq is None else pqsign.hybrid(signer, pq, data, namespace, pq_public)


fingerprint = fingerprint_of_line          # SHA256:... of an OpenSSH public key line, worked out here, never taken from a host (sshwire)


def request(signer, op: str, machine: str, now: float | None = None, nonce: str | None = None, pq=None, pq_public: bytes | None = None,
            **fields) -> bytes:
    """The bytes storageforge-agentctl reads from stdin: one signed request for one machine, usable once. pq: the ML-DSA twin's
    signer, for a host that pinned it: the signature then carries both (pqsign.hybrid)."""
    if op not in OPS:
        raise ValueError(f'{op} is not an agent operation')
    if not MACHINE_RE.fullmatch(machine or ''):
        raise ValueError('bad machine id')
    nonce = nonce or secrets.token_hex(16)
    if not names.HEX32.fullmatch(nonce):
        raise ValueError('bad nonce')
    body = {'op': op, 'machine': machine, 'issued': int(now or time.time()), 'nonce': nonce}
    body.update({k: v for k, v in fields.items() if v not in (None, False, [])})
    payload = json.dumps(body, separators=(',', ':')).encode()
    sig = _sign(signer, payload, NS_REQUEST, pq, pq_public).encode()
    return f'STORAGEFORGE-AGENTCTL 1\n{len(payload)}\n{len(sig)}\n'.encode() + payload + sig


def plugin_entry(descriptor: bytes, signer: str) -> dict:
    """A manifest's entry for a plugin, from its signed descriptor: its name, the descriptor's hash, who signed it (release or
    operator), and the needs the descriptor declares, word for word. The agent and storageforge-agentctl both refuse a manifest that
    gives a plugin anything else. The controller holds no key that makes a descriptor: it only carries them."""
    if signer not in ('release', 'operator'):
        raise ValueError('a plugin is signed by the release key or by an operator key')
    d = json.loads(descriptor)
    if not isinstance(d, dict) or not re.fullmatch(r'[a-z][a-z0-9-]{0,31}', str(d.get('name') or '')) or not isinstance(d.get('needs', {}), dict):
        raise ValueError('not a plugin descriptor')
    return {'name': d['name'], 'descriptor': hashlib.sha256(descriptor).hexdigest(), 'signer': signer, 'needs': d.get('needs', {})}


def manifest(signer, agent_fingerprint: str, machine: str, counter: int, image: str, entries: list[dict],
             now: float | None = None, pq=None, pq_public: bytes | None = None) -> tuple[str, str]:
    """A host's manifest and the controller's signature of it: which plugins, at which hashes, with which needs, for the agent
    with this key on this machine, with the time and a counter that only goes up. pq: as for request."""
    if not IMAGE_RE.fullmatch(image):
        raise ValueError('the agent image is named by its digest: name@sha256:...')
    if not MACHINE_RE.fullmatch(machine or '') or counter < 1:
        raise ValueError('a manifest names a machine, and its counter starts at 1')
    body = {'format': 1, 'agent': agent_fingerprint, 'machine': machine, 'counter': counter, 'issued': int(now or time.time()),
            'image': image, 'plugins': sorted(entries, key=lambda e: e['name'])}
    text = json.dumps(body, separators=(',', ':'))
    return text, _sign(signer, text.encode(), NS_MANIFEST, pq, pq_public)


# ── the tunnel ──────────────────────────────────────────────────────
def _address(host: str, port: int) -> str:
    """host:port with host as an address: a name is looked up here, on the controller, so that the agent looks nothing up and the
    host's firewall rule can name the one address it may reach."""
    import ipaddress
    import socket
    try:
        ip = ipaddress.ip_address(host.strip('[]'))
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0])
        except (OSError, IndexError, ValueError):
            raise AgentError(f'the agent endpoint {host} does not resolve to an address') from None
    if ip.is_unspecified or ip.is_multicast:
        raise AgentError(f'{ip} is not an address an agent can dial')
    return f'[{ip}]:{port}' if ip.version == 6 else f'{ip}:{port}'


def endpoint_for(conn, name: str) -> str | None:
    """Where this host's agent dials the receiver. Over the StorageForge network when the host and the controller are peers on it
    (the controller's address there, STORAGEFORGE_AGENT_PORT), else STORAGEFORGE_AGENT_ENDPOINT (host:port: the controller's LAN
    address, or the public address where remote nodes reach the tunnel container's machine). None when neither: then the agent gets
    no tunnel and reports nothing."""
    from . import sfnet, sfnetwork
    port = int(os.environ.get('STORAGEFORGE_AGENT_PORT', '').strip() or agenttunnel.DEFAULT_PORT)
    try:
        if sfnetwork.route(conn, name) is not None:
            network = sfnetwork.load(conn)
            me = sfnet.member(network, network['controller'])
            return _address(str(me['address']).split('/')[0], port)
    except AgentError:
        raise
    except Exception:
        pass                            # the network is one way of several: nothing about it may stop an apply
    configured = os.environ.get('STORAGEFORGE_AGENT_ENDPOINT', '').strip()
    if not configured:
        return None
    host, sep, p = configured.rpartition(':')
    if not sep or not p.isdigit() or not 0 < int(p) < 65536:
        raise AgentError('STORAGEFORGE_AGENT_ENDPOINT is host:port, where agents reach the receiver')
    return _address(host, int(p))


def tunnel_for(conn, name: str) -> dict | None:
    """The receiver an agent's tunnel dials and pins, as the signed request carries it, or None when there is no receiver yet."""
    key = agenttunnel.receiver_public()
    endpoint = endpoint_for(conn, name) if key else None
    return {'endpoint': endpoint, 'key': key} if key and endpoint else None


def save_delivery(conn, name: str, fp: str, counter: int, text: str, sig: str, plugins: list[tuple[bytes, str, str]], tunnel: bool = True):
    """What the receiver hands this host's agent from its next session on. With a tunnel, each plugin's program has to be in the
    release's folder as its descriptor names it, or the apply stops here, before the host is asked to make a container for it."""
    sent = [{'descriptor': d.decode(), 'signature': s} for d, s, _kind in plugins]
    for p in sent if tunnel else []:
        try:
            agenttunnel.program_of(p['descriptor'])
        except (OSError, ValueError, agenttunnel.TunnelError) as exc:
            raise AgentError(str(exc)) from None
    conn.execute('DELETE FROM agent_deliveries WHERE host = :h', {'h': name})
    conn.execute("""INSERT INTO agent_deliveries (host, fingerprint, counter, manifest, signature, plugins_json, updated_at)
                    VALUES (:h, :f, :c, :m, :s, :p, :t)""",
                 {'h': name, 'f': fp, 'c': counter, 'm': text, 's': sig, 'p': json.dumps(sent), 't': int(time.time())})


def release_plugin(arch: str, name: str) -> tuple[bytes, str, str]:
    """A plugin of the release, for a kind of machine: its signed descriptor, the signature, and who signed it ('release', or
    'operator' for one in the folder's operator/ part, which an operator signed with a key the controller never holds). The
    controller only carries them; the host checks the signature against keys the controller cannot change."""
    arch = {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(arch, arch)
    if not re.fullmatch(r'[a-z][a-z0-9-]{0,31}', name or '') or arch not in ('x86_64', 'aarch64'):
        raise AgentError(f'no plugin {str(name)[:40]} for {arch or "this kind of machine"}')
    folder = agenttunnel.plugins_dir()
    for sub, signer in ((folder / arch if folder else None, 'release'), (folder / 'operator' / arch if folder else None, 'operator')):
        if sub and (sub / f'{name}.plugin.json').is_file() and (sub / f'{name}.plugin.sig').is_file():
            descriptor = (sub / f'{name}.plugin.json').read_bytes()
            if len(descriptor) > 16 << 10:
                break
            sig = (sub / f'{name}.plugin.sig').read_text()
            if len(sig) > MAX_RELEASE_SIGNATURE:    # carried whole or not at all: a cut ML-DSA block would only be refused on the host
                raise AgentError(f'the signature of the plugin {name} is over 16 KiB')
            return descriptor, sig, signer
    raise AgentError(f'the release has no plugin {name} for {arch}')


# What a plugin of the release gives a host, in words, shown where plugins are switched on. A plugin that declares any privilege
# takes agent.privilege (routes_agent.py); the files plugin is root on the host in effect, and says so first.
PLUGIN_NOTES = {
    'heartbeat': 'Silence noticed within seconds. Declares nothing.',
    'logs': 'The journal pushed as it is written. Reads the journal as the systemd-journal group.',
    'health': 'CPU, memory, disks and whether SSH is up. Reads /proc and /sys and sees the host\'s processes.',
    'network': 'Traffic, and who is on the shares. On the host\'s network.',
    'disks': 'SMART health of each disk and its errors as they happen. Reads the whole disks and holds SYS_RAWIO, which lets it send '
             'a disk any command, not only reads.',
    'disks-nvme': 'ROOT ON THIS HOST IN EFFECT. Same as disks, plus SYS_ADMIN so the kernel allows NVMe SMART health log ioctls '
                  'on monitoring-only hosts without SSH collection. Because SYS_ADMIN can undo the masks over SSH\'s keys, whoever '
                  'takes over the agent while it runs has what root has. Switch it on only where that is worth it.',
    'files': 'ROOT ON THIS HOST IN EFFECT. Every change to every file as it happens, which process and account made it, hand edits '
             'and reads out of hours. It holds SYS_ADMIN, SYS_PTRACE and DAC_READ_SEARCH and sees every process: it can read any file '
             'on the host and undo the masks over SSH\'s keys, and whoever takes over the agent while it runs has what root has. '
             'Switch it on only where that is worth it.',
    'scan': 'The read-only scans, carried in the plugin, for a host with no SSH scan access. Reads the host\'s root read-only, with '
            'SSH\'s and the controller\'s secrets masked.',
    'sentinel': 'The sentinel\'s events through the agent. Reads the journal as the systemd-journal group.',
}
ROOT_IN_EFFECT = ('files', 'disks-nvme')


def release_plugins() -> list[dict]:
    """The plugins of the release this controller can offer, with what each declares and the words for it. Only signed ones."""
    folder = agenttunnel.plugins_dir()
    out = []
    for arch in ('x86_64', 'aarch64'):
        sub = folder / arch if folder else None
        for d in sorted(sub.glob('*.plugin.json')) if sub and sub.is_dir() else []:
            name = d.name.removesuffix('.plugin.json')
            if any(p['name'] == name for p in out) or not (sub / f'{name}.plugin.sig').is_file():
                continue
            try:
                needs = json.loads(d.read_bytes()[:16 << 10]).get('needs') or {}
            except ValueError:
                continue
            out.append({'name': name, 'needs': needs, 'privileged': bool(needs), 'root_in_effect': name in ROOT_IN_EFFECT,
                        'note': PLUGIN_NOTES.get(name, 'A plugin of the release.')})
    return out


# ── what the controller is configured with ──────────────────────────
def agent_image() -> str:
    """The agent's image, by digest, from STORAGEFORGE_AGENT_IMAGE. There is no default: a tag can be moved to other bytes, and the
    digest is what ties what runs on a host to the image that was scanned and signed."""
    image = os.environ.get('STORAGEFORGE_AGENT_IMAGE', '').strip()
    if not image:
        raise AgentError('STORAGEFORGE_AGENT_IMAGE is not set: name the agent image by its digest (registry/storageforge-agent@sha256:...)')
    if not IMAGE_RE.fullmatch(image):
        raise AgentError('STORAGEFORGE_AGENT_IMAGE does not name an image by its digest (registry/storageforge-agent@sha256:...)')
    return image


def image_signature() -> str:
    """The signature of the agent image's digest, from the file STORAGEFORGE_AGENT_IMAGE_SIG names (image.sig in
    STORAGEFORGE_AGENT_DIR if it names none). It is made with the release key, or with a key the operator put on their hosts
    (docs/agent.md), and is not secret. The controller carries it and cannot make it: storageforge-agentctl runs no image without
    one, so a controller that was taken over cannot have another image run on a host."""
    path = os.environ.get('STORAGEFORGE_AGENT_IMAGE_SIG', '').strip() or str(Path(os.environ.get('STORAGEFORGE_AGENT_DIR', '').strip() or '.') / 'image.sig')
    try:
        text = Path(path).read_text()
    except OSError:
        raise AgentError(f'no signature of the agent image at {path}: the release has one beside the image, and STORAGEFORGE_AGENT_IMAGE_SIG names it') from None
    if len(text) > MAX_RELEASE_SIGNATURE or 'BEGIN SSH SIGNATURE' not in text:
        raise AgentError(f'{path} is not an SSH signature')
    return text


def pq_program(conn, name: str, why: str) -> bytes:
    """storageforge-agentctl for the host's kind of machine, refused when it predates ML-DSA-87 signatures (knows_mldsa), before the host
    is touched: why says what it would come to. Installing one would enroll an agent that apply then refuses (old_agentctl), and set
    up again with one would pin nothing."""
    arch = host_arch(conn, name)
    program = agentctl_program(arch)
    if not knows_mldsa(program):
        raise AgentError(f'the storageforge-agentctl in STORAGEFORGE_AGENT_DIR for {arch} predates ML-DSA-87 signatures, so {why}: put the '
                         'one of this release there (agent/build.sh)')
    return program


def agentctl_program(arch: str) -> bytes:
    """storageforge-agentctl for a kind of machine, from STORAGEFORGE_AGENT_DIR (the image has it; agent/build.sh makes it)."""
    arch = {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(arch, arch)
    if arch not in ('x86_64', 'aarch64'):
        raise AgentError(f'the agent is built for x86_64 and arm64, and this host is {arch or "of a kind the scan did not tell"}')
    folder = os.environ.get('STORAGEFORGE_AGENT_DIR', '').strip()
    path = Path(folder) / arch / 'storageforge-agentctl' if folder else None
    if not path or not path.is_file():
        raise AgentError('STORAGEFORGE_AGENT_DIR has no storageforge-agentctl for ' + arch + ': build it with agent/build.sh')
    data = path.read_bytes()
    if not data.startswith(b'\x7fELF') or len(data) > 32 * 1024 * 1024:      # a release build is about 1.5 MB; a debug build is larger
        raise AgentError(f'{path} is not the program')
    return data


def host_arch(conn, name: str) -> str:
    """The machine a host is, from its last scan (uname -m)."""
    inv = conn.scalar('SELECT inventory_json FROM hosts WHERE hostname = :h', {'h': name})
    inv = (inv if isinstance(inv, dict) else json.loads(inv or '{}')) or {}
    for line in str(inv.get('packages') or '').splitlines():       # an agent's own report: arch<TAB>x86_64
        if line.startswith('arch\t'):
            return line.split('\t', 1)[1].strip()
    pk = inv.get('pkglist')             # an SSH scan: the package survey (pkglist.parse) says it, as amd64 or arm64
    return str(pk.get('arch') or '') if isinstance(pk, dict) else ''


def runtime_hint(conn, name: str) -> dict:
    """What the last scan says about a runtime on the host, to tell the user before anything runs. Only a hint: the answer that
    counts is storageforge-agentctl's own, read on the host when the agent is set up."""
    rows = conn.all("""SELECT d.engine FROM docker_hosts d JOIN hosts h ON h.host_id = d.host_id WHERE h.hostname = :h""", {'h': name})
    engines = sorted({str(r[0] or '').split()[0].lower() for r in rows if r[0]})
    return {'known': engines, 'text': (f'the last scan found {" and ".join(engines)}' if engines else
                                       'the last scan found no Docker or Podman: if the host has LXC the agent runs there, and if it has '
                                       'no runtime at all you will be asked before Podman is installed')}


# ── the table ───────────────────────────────────────────────────────
COLUMNS = ('host', 'enabled', 'state', 'public_key', 'fingerprint', 'runtime', 'image', 'counter', 'manifest_sha', 'detail',
           'enrolled_at', 'updated_at', 'updated_by', 'receiver_key', 'endpoint', 'checked_at', 'check_json', 'wiped_at', 'mode', 'host_key',
           'mldsa_key', 'mldsa_pending', 'manifest_aside')


def get(conn, name: str) -> dict | None:
    row = conn.one(f'SELECT {", ".join(COLUMNS)} FROM agents WHERE host = :h', {'h': name})
    return row | {'enabled': bool(row['enabled'])} if row else None


def view(conn) -> list[dict]:
    """Every host with its agent's state. A host that was never switched on is `off`."""
    rows = conn.dicts(f"""SELECT h.hostname AS host, {", ".join("a." + c for c in COLUMNS[1:])} FROM hosts h
                          LEFT JOIN agents a ON a.host = h.hostname ORDER BY h.hostname""")
    out = []
    for d in rows:
        out.append(d | {'enabled': bool(d['enabled']), 'state': d['state'] or 'off', 'counter': d['counter'] or 0, 'public_key': None,
                        'mode': d['mode'] or 'ssh', 'deploy_ready': deploy.ready(conn, d['host']), 'plugins': plugins_of(conn, d['host']),
                        'mldsa_key': _mldsa_fp(d['mldsa_key']), 'mldsa_pending': _mldsa_fp(d['mldsa_pending']),
                        # what Set up again set aside, until an apply puts a manifest in place: plugins are then the ones on record
                        'manifest_aside': aside_of(d['manifest_aside']),
                        # its storageforge-agentctl predates ML-DSA-87: Set up again is the action, and apply is refused until then
                        'setup_again': bool(d['fingerprint'] and d['state'] in ('running', 'stopped') and old_agentctl(conn, d['host']))})
    return out


def plugins_of(conn, name: str) -> list[str]:
    """The plugins on record for the host, which saving its Plugins unchanged and Set up again apply: those its delivered manifest
    names, or, where Set up again set the host's manifest aside and no apply has put one in place since (so there is no delivery),
    those this controller had on record then. What the agent runs now is the delivery alone (agentwatch.plugins_by_host)."""
    delivered = agentwatch.plugins_by_host(conn, name)
    if name in delivered:
        return delivered[name]
    aside = aside_of(conn.scalar('SELECT manifest_aside FROM agents WHERE host = :h', {'h': name}))
    return aside['plugins'] if aside else []


def aside_of(text: str | None) -> dict | None:
    """agents.manifest_aside read back: what Set up again set aside on the host (outcome, sha256, counter) and the plugins this
    controller had on record then, or None where nothing was set aside since the last apply. A value not of that shape is read as
    a manifest set aside with no plugins known, never as nothing set aside, so the agent's line keeps saying so."""
    if text is None:
        return None
    try:
        got = json.loads(text)
    except ValueError:
        got = None
    got = got if isinstance(got, dict) else {}
    plugins = got.get('plugins') if isinstance(got.get('plugins'), list) else []
    sha, counter = got.get('sha256'), got.get('counter')
    return {'outcome': 'none' if got.get('outcome') == 'none' else 'set-aside',
            'sha256': sha if isinstance(sha, str) and re.fullmatch(r'[0-9a-f]{64}', sha) else None,
            'counter': counter if isinstance(counter, int) and not isinstance(counter, bool) and counter >= 0 else None,
            'plugins': [str(n) for n in plugins if isinstance(n, str) and n][:64]}


def _mldsa_fp(b64: str | None) -> str | None:
    """The fingerprint of a pinned ML-DSA-87 key, which is what a page shows of it."""
    try:
        return pqsign.fingerprint(base64.b64decode(b64, validate=True)) if b64 else None
    except ValueError:
        return 'not a key'


def mldsa_of(reply: dict) -> str | None:
    """The agent's ML-DSA-87 public key from storageforge-agentctl's answer ('mldsa87 <base64>'), as the base64 that is pinned; None
    when the answer has none (the agent has not made it yet). A value that is not an ML-DSA-87 key is refused, never pinned."""
    line = reply.get('mldsa_public')
    if line is None:
        return None
    if not isinstance(line, str) or len(line) > 4000:
        raise AgentError('what came back as the agent\'s ML-DSA-87 key is not one')
    try:
        return pqsign.public_b64(pqsign.public_raw(line))
    except pqsign.PQSignError as exc:
        raise AgentError(f'what came back as the agent\'s ML-DSA-87 key is not one: {exc}') from None


def learn_mldsa(db: Database, conn, name: str, actor: str, row: dict, reply: dict) -> dict:
    """Pins the agent's ML-DSA-87 key from an apply's answer, at the moment its Ed25519 key's manifest is taken: the first key that
    comes back is pinned, the same key again changes nothing, and another key is kept in mldsa_pending for an admin to accept
    (accept_mldsa) while the pinned one stays in force. What happened, for the audit log."""
    pinned = row.get('mldsa_key')
    if 'mldsa_public' not in reply:
        # No such key at all: a storageforge-agentctl from before ML-DSA-87 (a host restored from an old backup, a program put back
        # by hand), which apply refuses once it is known (old_agentctl). Said on the agent's line and in the answer, never a plain
        # success: no apply can pin the agent's key through it.
        note = ('its storageforge-agentctl answered as one from before ML-DSA-87 signatures, with no ML-DSA-87 key of the agent\'s'
                + ('' if pinned else ', so none is pinned and the receiver refuses its batches') + ': set the agent up again ('
                + SETUP_AGAIN_HOW.format(host=name) + ')')
        _save(conn, name, actor, detail=note)
        _audit(db, conn, actor, 'agent.mldsa', 'failed', name, row['fingerprint'], {'error': 'storageforge-agentctl reported no ML-DSA-87 key: it predates them'})
        return {'mldsa': 'old-agentctl', 'warning': note}
    try:
        theirs = mldsa_of(reply)
    except AgentError as exc:
        _audit(db, conn, actor, 'agent.mldsa', 'failed', name, row['fingerprint'], {'error': str(exc)[:300]})
        return {'mldsa': 'refused', 'warning': f'{exc}: nothing was pinned, and the receiver refuses its batches'}
    if theirs is None:
        if pinned:
            return {'mldsa': 'pinned'}
        # a storageforge-agentctl that reads ML-DSA-87, whose agent has not made its key yet: the next apply pins it
        return {'mldsa': 'none', 'warning': 'the agent has not made its ML-DSA-87 key yet (it makes it on its first start with the new '
                                            'image), so none is pinned and the receiver refuses its batches: save its Plugins again once it runs'}
    if pinned == theirs:
        if row.get('mldsa_pending'):
            _save(conn, name, actor, mldsa_pending=None)
        return {'mldsa': 'pinned'}
    if not pinned:
        _save(conn, name, actor, mldsa_key=theirs, mldsa_pending=None)
        _audit(db, conn, actor, 'agent.mldsa', 'ok', name, row['fingerprint'], {'pinned': pqsign.fingerprint(base64.b64decode(theirs))})
        return {'mldsa': 'pinned-now'}
    if row.get('mldsa_pending') != theirs:
        _save(conn, name, actor, mldsa_pending=theirs)
        _audit(db, conn, actor, 'agent.mldsa', 'denied', name, row['fingerprint'],
               {'pinned': _mldsa_fp(pinned), 'came_back': pqsign.fingerprint(base64.b64decode(theirs))})
    return {'mldsa': 'changed'}


def accept_mldsa(db: Database, host: str, actor: str | None = None, *, expect: str) -> dict:
    """An admin takes the ML-DSA-87 key that came back other than the pinned one (mldsa_pending): from the receiver's next batch on,
    only that key's signatures count. expect is the fingerprint the admin was shown: another apply may have put another key in
    mldsa_pending since, and that one is never taken in its place (code 'pending-changed'; the page asks again). The comparison and
    the write are one UPDATE, guarded by the key compared, so an apply at the same moment cannot slip in between."""
    actor = actor or actor_name()
    conn = db.connect()
    try:
        name = deploy.canonical(conn, host)
        row = get(conn, name)
        if not row or not row['fingerprint']:
            raise AgentError(f'{name} has no agent enrolled')
        if not row.get('mldsa_pending'):
            raise AgentError(f'the agent on {name} has no other ML-DSA-87 key waiting to be accepted', 'no-pending')
        before, after = _mldsa_fp(row.get('mldsa_key')), _mldsa_fp(row['mldsa_pending'])
        changed = f'the ML-DSA-87 key waiting for the agent on {name} is {after}, not the {expect} you were shown: look at it again before accepting it'
        if after != expect:
            _audit(db, conn, actor, 'agent.mldsa-accept', 'denied', name, row['fingerprint'], {'before': before, 'after': after, 'expected': expect})
            raise AgentError(changed, 'pending-changed')
        took = conn.execute('UPDATE agents SET mldsa_key = mldsa_pending, mldsa_pending = NULL, updated_at = :t, updated_by = :a '
                            'WHERE host = :h AND mldsa_pending = :seen', {'t': int(time.time()), 'a': actor, 'h': name, 'seen': row['mldsa_pending']}).rowcount
        if took != 1:
            _audit(db, conn, actor, 'agent.mldsa-accept', 'denied', name, row['fingerprint'], {'before': before, 'after': None, 'expected': expect})
            raise AgentError(f'the ML-DSA-87 key waiting for the agent on {name} changed while it was being accepted: look at it again '
                             'before accepting it', 'pending-changed')
        _audit(db, conn, actor, 'agent.mldsa-accept', 'ok', name, row['fingerprint'], {'before': before, 'after': after, 'expected': expect})
        return {'host': name, 'mldsa_key': after, 'before': before}
    finally:
        conn.close()


def _save(conn, name: str, actor: str, **fields):
    if 'state' in fields and fields['state'] not in STATES:
        raise ValueError(f'not an agent state: {fields["state"]}')
    if 'detail' in fields:
        fields['detail'] = str(fields['detail'] or '')[-2000:]
    fields |= {'updated_at': int(time.time()), 'updated_by': actor}
    if get(conn, name) is None:
        conn.execute("INSERT INTO agents (host, enabled, state, counter, updated_at, updated_by) VALUES (:h, 0, 'off', 0, :t, :a)",
                     {'h': name, 't': fields['updated_at'], 'a': actor})
    sets = ', '.join(f'{k} = :{k}' for k in fields)
    conn.execute(f'UPDATE agents SET {sets} WHERE host = :host_name', fields | {'host_name': name})


def switch(conn, host: str, on: bool, actor: str) -> dict:
    """The per-host switch. On says the agent may be set up on this host; it does nothing on the host by itself. Off is refused
    while an agent is enrolled there: remove it first, so that no agent is left running that the controller no longer counts."""
    name = deploy.canonical(conn, host)
    if not conn.scalar('SELECT count(*) FROM hosts WHERE hostname = :h', {'h': name}):
        raise LookupError(f'no host {host}')
    if conn.scalar('SELECT count(*) FROM network_devices WHERE name = :n', {'n': name}):
        raise AgentError(f'{name} is a network device: routers, firewalls, switches and appliances stay agentless')
    row = get(conn, name)
    if not on and row and row['state'] in ('running', 'stopped', 'wiped'):
        raise AgentError(f'{name} has an agent enrolled: remove it before switching the agent off for this host')
    if on and row and row['state'] in ('running', 'stopped', 'wiped'):
        # An agent that is enrolled keeps its state: only the switch is set. Overwriting the
        # state would forget its session and clear the wiped guards.
        _save(conn, name, actor, enabled=1)
    else:
        _save(conn, name, actor, enabled=1 if on else 0, state='on' if on else 'off', **({} if on else {'detail': ''}))
    return get(conn, name)


# ── talking to storageforge-agentctl ────────────────────────────────
def read_reply(out: bytes) -> dict:
    """The one line of JSON storageforge-agentctl prints. Anything else is not an answer."""
    lines = [line for line in out[-MAX_REPLY:].decode('utf-8', 'replace').splitlines() if line.strip()]
    try:
        reply = json.loads(lines[-1]) if lines and len(out) <= MAX_REPLY else None
    except ValueError:
        reply = None
    if not isinstance(reply, dict) or not isinstance(reply.get('ok'), bool):
        raise AgentError('the host answered something that is not an answer of storageforge-agentctl')
    return reply


def _send(vault: Vault, conn, name: str, req: bytes, timeout: int, log=None) -> tuple[int, bytes, bytes]:
    """One request over ssh as the managing account, with its key from the vault and the host key that is pinned. log: the run's, for a
    move to another path."""
    addr = connect_address(conn, name)
    port = conn.scalar('SELECT ssh_port FROM hosts WHERE hostname = :h', {'h': name}) or 22
    kid = conn.scalar('SELECT key_id FROM ssh_keys WHERE name = :n', {'n': LOGIN_KEY})
    if kid is None:
        raise AgentError('no agent login key yet: set the agent up on a host first')
    with ephemeral_agent(vault.decrypt_key(kid, 'deploy'), ttl=timeout + 60) as sock:
        t = hostpaths.open_transport(conn, Transport, host=addr, port=port, what='agent', audit=AuditLog(vault.db, conn, vault.audit_key), log=log,
                                     user=MANAGER, agent_sock=sock, known_hosts=str(known_hosts_path()), isolated=True, strict=True,
                                     subject_type='host', subject=name)
        try:
            # the account can start one program whatever is asked for here, so what is asked for is its name
            p = subprocess.run(t.argv('storageforge-agentctl'), input=req, capture_output=True, timeout=timeout, env=child_env())
        finally:
            t.close()
    return p.returncode, p.stdout, p.stderr


def call(db: Database, host: str, op: str, *, timeout: int = 900, group_id: str | None = None, actor: str | None = None, **fields) -> dict:
    """One signed request to a host's storageforge-agentctl; returns its answer. Raises AgentError when it refused or failed, with
    its reason. With group_id the request is recorded as a run of that group, as a deploy is, so the UI can show it."""
    conn = db.connect()
    run_id, status, text, moved = None, 'failed', '', []
    try:
        name = deploy.canonical(conn, host)
        machine = deploy._machine(conn, name)
        if not machine:
            raise AgentError(f'{name} has no machine id on record: scan it first, so that requests can be signed for that machine only')
        if group_id:
            run_id = conn.scalar("""INSERT INTO deploy_runs (group_id, host, kind, ref, mode, status, actor, started_at)
                                    VALUES (:g, :h, 'agent', :r, 'apply', 'running', :a, :t) RETURNING run_id""",
                                 {'g': group_id, 'h': name, 'r': op, 'a': actor or actor_name(), 't': int(time.time())})
        try:
            with Vault(db, conn).unlock() as v:
                pq, pq_public = _pq_signer(v, conn, name)
                rc, out, err = _send(v, conn, name, request(_signer(v), op, machine, pq=pq, pq_public=pq_public, **fields), timeout,
                                     log=moved.append if run_id else errlog.say)
        except subprocess.TimeoutExpired:
            raise AgentError(f'{name} did not answer {op} in {timeout} seconds') from None
        try:
            reply = read_reply(out)
        except AgentError:
            tail = (deploy.ssh_failure(err.decode('utf-8', 'replace'), connect_address(conn, name),
                                       conn.scalar('SELECT ssh_port FROM hosts WHERE hostname = :h', {'h': name}) or 22, name).strip()
                    if rc == 255 else err.decode('utf-8', 'replace')[-500:].strip())
            raise AgentError(f'{name}: {op} got no answer ({tail or "exit " + str(rc)})') from None
        text = json.dumps(reply)[:4000]
        if rc != 0 or not reply['ok']:
            raise AgentError(f'{name}: {str(reply.get("why") or "refused")[:500]}', str(reply.get('error') or '')[:40] or None)
        status = 'ok'
        return reply
    except AgentError as exc:
        text = text or str(exc)
        raise
    finally:
        if run_id:
            conn.execute('UPDATE deploy_runs SET status = :s, output = :o, finished_at = :f WHERE run_id = :r',
                         {'s': status, 'o': ''.join(m.strip() + '\n' for m in moved) + text, 'f': int(time.time()), 'r': run_id})
        conn.close()


def _audit(db, conn, actor: str, action: str, outcome: str, name: str, fp: str | None, detail: dict):
    with Vault(db, conn).unlock() as v:
        AuditLog(db, conn, v.audit_key).append(actor, action, outcome, name, fp, detail)


def _runtime(reply: dict) -> str | None:
    return reply.get('runtime') if reply.get('runtime') in RUNTIMES else None


# ── the lifecycle ───────────────────────────────────────────────────
INSTALL_OLD = ('an agent enrolled with it would check Ed25519 alone and be refused every apply until set up again: nothing was '
               'enrolled')


def install(db: Database, host: str, actor: str | None = None, install_podman: bool = False, accept_new_key: bool = False,
            group_id: str | None = None) -> dict:
    """Set the agent up on a host and enroll it: the setup through the host's deploy access, then storageforge-agentctl makes the
    container, the agent makes its key, and the public half is read back and pinned. A host with no container runtime is not
    touched further until install_podman says the user was told Podman will be installed."""
    actor = actor or actor_name()
    conn = db.connect()
    try:
        name = deploy.canonical(conn, host)
        row = get(conn, name)
        if not row or not row['enabled']:
            raise AgentError(f'the agent is switched off for {name}: switch it on for this host first')
        if row['state'] in ('running', 'stopped'):
            raise AgentError(f'{name} has an agent enrolled already: remove it before enrolling another')
        if not deploy.ready(conn, name):
            raise AgentError(f'{name} has no deploy access yet, and the agent is set up through it: set up deploy access first')
        image, image_sig, program = agent_image(), image_signature(), pq_program(conn, name, INSTALL_OLD)
        with Vault(db, conn).unlock() as v:
            signing_pub, login_pub = ensure_keys(v)
            mldsa_pub = ensure_pq_key(v)
        try:
            r = deploy.run(db, name, setup_script(signing_pub, login_pub, program, accept_new_key, mldsa_pub=mldsa_pub), kind='agent', ref='setup',
                           mode='apply', actor=actor, group_id=group_id, data=program)
            if r['status'] != 'ok':
                raise AgentError(f'{name}: the setup did not finish: ' + (r['output'] or '').strip()[-600:])
            record_pq(conn, name, r['output'], actor)
            return enroll_set_up(db, conn, name, row, actor, image, image_sig, install_podman=install_podman, group_id=group_id)
        except Exception as exc:
            _save(conn, name, actor, state='failed', detail=str(exc))
            _audit(db, conn, actor, 'agent.install', 'failed', name, None, {'error': str(exc)[:500]})
            raise
    finally:
        conn.close()


def enroll_set_up(db: Database, conn, name: str, row: dict, actor: str, image: str, image_sig: str, install_podman: bool = False,
                  group_id: str | None = None) -> dict:
    """The enrollment on a host the setup has run on: storageforge-agentctl reads its runtimes, makes the container, the agent makes its
    key, the public half is read back over the pinned SSH connection and pinned here, and the first manifest is applied. Through the
    host's deploy access (install) or, on a monitoring-only host, after an admin ran the setup by hand (agentmonitor.adopt)."""
    pre = call(db, name, 'preflight', group_id=group_id, actor=actor, timeout=120)
    runtimes = [x for x in pre.get('runtimes') or [] if x in ('docker', 'podman', 'pct', 'incus', 'lxc')]
    if not runtimes and not install_podman:
        _save(conn, name, actor, state='needs-podman', detail=PODMAN_NOTICE)
        return {'host': name, 'state': 'needs-podman', 'message': PODMAN_NOTICE}
    got = call(db, name, 'enroll', group_id=group_id, actor=actor, image=image, image_signature=image_sig,
               install_podman=bool(install_podman and not runtimes))
    public = str(got.get('public_key') or '')
    if not PUBLIC_RE.fullmatch(public):
        raise AgentError(f'{name}: what came back from the enrollment is not an agent key')
    fp = fingerprint(public)
    mldsa = mldsa_of(got)          # its ML-DSA-87 key, pinned with the Ed25519 one; an agent enrolled anew has both anew
    # an agent enrolled anew holds no manifest, and nothing an earlier agent's Set up again set aside is its own (manifest_aside)
    _save(conn, name, actor, public_key=public, fingerprint=fp, runtime=_runtime(got), image=image, enrolled_at=int(time.time()), manifest_sha=None,
          wiped_at=None, checked_at=None, check_json=None, mldsa_key=mldsa, mldsa_pending=None, manifest_aside=None)
    _audit(db, conn, actor, 'agent.enroll', 'ok', name, fp, {'runtime': _runtime(got), 'image': image, 'podman_installed': bool(install_podman and not runtimes),
                                                             'after_wipe': bool(row.get('wiped_at')), 'mldsa': _mldsa_fp(mldsa)})
    applied = apply(db, name, [], actor=actor, group_id=group_id)
    return {'host': name, 'state': 'running', 'fingerprint': fp, 'runtime': applied['runtime'], 'notes': [str(n)[:300] for n in (got.get('notes') or [])][:10]}


def apply(db: Database, host: str, plugins: list[tuple[bytes, str, str]], actor: str | None = None, group_id: str | None = None,
          accept_new_key: bool = False) -> dict:
    """Sign a new manifest for a host and have its container made again for it. plugins: (descriptor bytes, its signature, 'release'
    or 'operator') for each plugin the host is to run; with none the agent runs and has nothing to do. The counter goes up by one
    for every manifest signed, whether the host took it or not, and never comes down.

    With a receiver running, the request also names it (tunnel_for), and the manifest and plugins are left for it to deliver. A
    receiver key other than the one the host pinned is sent only with accept_new_key, which a person gives.

    Privilege needs a person (roadmap 11.2): the one route that calls this with plugins (POST /api/agents/<host>/plugins) asks for a
    fresh password, and for agent.privilege when a plugin declares any need or a new receiver key is accepted."""
    actor = actor or actor_name()
    conn = db.connect()
    try:
        name = deploy.canonical(conn, host)
        row = get(conn, name)
        if not row or not row['enabled'] or not row['fingerprint']:
            raise AgentError(f'{name} has no agent enrolled')
        if row['state'] == 'wiped':
            raise AgentError(f'the agent on {name} was wiped: an admin enrolls it again', 'wiped')
        if old_agentctl(conn, name):
            # before any request: the old program could not report the agent's ML-DSA-87 key, nor read an image signature with the
            # release key's ML-DSA block (over its 4 KiB), and an apply does not replace it
            raise AgentError(old_agentctl_refusal(name), 'setup-again')
        machine = deploy._machine(conn, name)
        image, image_sig = agent_image(), image_signature()      # the image this controller is set to now: applying is also how an agent is updated
        entries = [plugin_entry(descriptor, signer) for descriptor, _sig, signer in plugins]
        tunnel = tunnel_for(conn, name)
        new_key = bool(tunnel and row.get('receiver_key') and row['receiver_key'] != tunnel['key'])
        if new_key and not accept_new_key:
            raise AgentError(f'{name} pinned another receiver key for its tunnel than this receiver has: the receiver was set up again, '
                             'or something else holds its folder. Accept the new key for this host if you made it', 'tunnel-key')
        conn.execute('UPDATE agents SET counter = counter + 1 WHERE host = :h', {'h': name})
        counter = conn.scalar('SELECT counter FROM agents WHERE host = :h', {'h': name})
        with Vault(db, conn).unlock() as v:
            pq, pq_public = _pq_signer(v, conn, name)
            text, sig = manifest(_signer(v), row['fingerprint'], machine, counter, image, entries, pq=pq, pq_public=pq_public)
        sent = [{'descriptor': descriptor.decode(), 'signature': s} for descriptor, s, _signer_kind in plugins]
        before = conn.all('SELECT host, fingerprint, counter, manifest, signature, plugins_json, updated_at FROM agent_deliveries WHERE host = :h', {'h': name})
        save_delivery(conn, name, row['fingerprint'], counter, text, sig, plugins, tunnel=tunnel is not None)
        try:
            got = call(db, name, 'apply', group_id=group_id, actor=actor, manifest=text, manifest_signature=sig, image_signature=image_sig, plugins=sent,
                       tunnel=tunnel, accept_new_tunnel_key=new_key)
        except AgentError as exc:
            # The agent never took this manifest. Left in place, the receiver would hand its plugins out as newer than the
            # host's and every tunnel session would be refused, so what was delivered before goes back.
            conn.execute('DELETE FROM agent_deliveries WHERE host = :h', {'h': name})
            for row_before in before:
                conn.execute('INSERT INTO agent_deliveries (host, fingerprint, counter, manifest, signature, plugins_json, updated_at) '
                             'VALUES (:h, :f, :c, :m, :s, :p, :t)', dict(zip('hfcmspt', row_before)))
            _audit(db, conn, actor, 'agent.apply', 'failed', name, row['fingerprint'], {'counter': counter, 'error': str(exc)[:500]})
            raise
        sha = hashlib.sha256(text.encode()).hexdigest()
        # a manifest is in place: what Set up again set aside is replaced, and the delivery is the record of its plugins again
        _save(conn, name, actor, state='running', runtime=_runtime(got), manifest_sha=sha, image=image, detail='', manifest_aside=None,
              **({'receiver_key': tunnel['key'], 'endpoint': tunnel['endpoint']} if tunnel else {}))
        learned = learn_mldsa(db, conn, name, actor, row, got)
        _audit(db, conn, actor, 'agent.apply', 'ok', name, row['fingerprint'],
               {'counter': counter, 'manifest': sha, 'plugins': [e['name'] for e in entries], 'needs': got.get('needs') if isinstance(got.get('needs'), dict) else {},
                'tunnel': tunnel['endpoint'] if tunnel else None, 'new_receiver_key': new_key, **learned})
        return {'host': name, 'state': 'running', 'counter': counter, 'manifest': sha, 'runtime': _runtime(got), 'tunnel': tunnel['endpoint'] if tunnel else None,
                **learned}
    finally:
        conn.close()


def lifecycle(db: Database, host: str, verb: str, actor: str | None = None) -> dict:
    """start, stop, restart or status of a host's agent, through storageforge-agentctl."""
    if verb not in ('start', 'stop', 'restart', 'status'):
        raise ValueError(f'not something an agent is asked: {verb}')
    actor = actor or actor_name()
    conn = db.connect()
    try:
        name = deploy.canonical(conn, host)
        row = get(conn, name)
        if not row or not row['fingerprint']:
            raise AgentError(f'{name} has no agent enrolled')
        if row['state'] == 'wiped' and verb in ('start', 'restart'):
            raise AgentError(f'the agent on {name} was wiped: an admin enrolls it again', 'wiped')
        got = call(db, name, verb, actor=actor, timeout=300)
        if verb == 'status':
            # what the host says, beside what is pinned here: a key that is not the pinned one is said, never taken
            theirs = str(got.get('fingerprint') or '')[:64]
            out = {'host': name, 'state': row['state'], 'running': got.get('running') is True, 'runtime': _runtime(got),
                   'counter': got.get('counter') if isinstance(got.get('counter'), int) else None, 'pinned': row['fingerprint'],
                   'key_matches': theirs == row['fingerprint'], 'enrolled_there': got.get('enrolled') is True}
            return out
        state = 'stopped' if verb == 'stop' else 'running'
        _save(conn, name, actor, state=state, **({'runtime': _runtime(got)} if _runtime(got) else {}))
        _audit(db, conn, actor, f'agent.{verb}', 'ok', name, row['fingerprint'], {})
        if verb != 'stop' and not row['manifest_sha']:
            # enrolled with no manifest (its first apply failed, or setting it up again set aside one it held): it starts with nothing
            return {'host': name, 'state': state, 'warning': no_manifest(conn, name)}
        return {'host': name, 'state': state}
    finally:
        conn.close()


def remove(db: Database, host: str, actor: str | None = None, group_id: str | None = None) -> dict:
    """Take the agent off a host: its container and its key through storageforge-agentctl, then the accounts, the sudoers line and
    the program through the host's deploy access. The key pinned here is forgotten first, which no host can undo: whatever is
    left there afterwards is no agent of this controller."""
    actor = actor or actor_name()
    conn = db.connect()
    try:
        name = deploy.canonical(conn, host)
        row = get(conn, name)
        if not row:
            raise AgentError(f'{name} has no agent')
        fp = row['fingerprint']
        _save(conn, name, actor, state='removed', public_key=None, fingerprint=None, manifest_sha=None, runtime=None, detail='', receiver_key=None, endpoint=None,
              mldsa_key=None, mldsa_pending=None, manifest_aside=None)
        conn.execute('DELETE FROM agent_deliveries WHERE host = :h', {'h': name})
        _audit(db, conn, actor, 'agent.remove', 'ok', name, fp, {})
        problems = []
        try:
            call(db, name, 'remove', group_id=group_id, actor=actor, timeout=300)
        except AgentError as exc:
            problems.append(str(exc))
        if deploy.ready(conn, name):
            r = deploy.run(db, name, remove_script(), kind='agent', ref='remove', mode='apply', actor=actor, group_id=group_id)
            if r['status'] != 'ok':
                problems.append((r['output'] or '').strip()[-400:])
        else:
            problems.append('the host has no deploy access any more: the accounts and the sudoers line are still there')
        pqsign.forget(conn, 'agent', name)
        if problems:
            _save(conn, name, actor, detail='removed here; on the host: ' + '; '.join(problems))
        return {'host': name, 'state': 'removed', 'problems': problems}
    finally:
        conn.close()


def install_precheck(conn, host: str, after_wipe_ok: bool) -> str:
    """What an install is refused for without touching the host, for the web route and the command line alike, so that both refuse
    the same way and at once: the agent switched off, an agent enrolled already, a host whose agent was wiped (enrolling one there again
    is a person's decision: agent.privilege on the web, --after-wipe on the command line; code 'privilege'), no deploy access, or a
    release missing the image, its signature or storageforge-agentctl for the host's kind of machine. Returns the host's name."""
    name = deploy.canonical(conn, host)
    row = get(conn, name)
    if not row or not row['enabled']:
        raise AgentError(f'the agent is switched off for {name}: switch it on for this host first')
    if row['state'] in ('running', 'stopped'):
        raise AgentError(f'{name} has an agent enrolled already: remove it before enrolling another')
    if (row['state'] == 'wiped' or row.get('wiped_at')) and not after_wipe_ok:
        raise AgentError(f'the agent on {name} was wiped: enrolling one there again takes agent.privilege, which admins hold', 'privilege')
    if not deploy.ready(conn, name):
        raise AgentError(f'{name} has no deploy access yet, and the agent is set up through it: set up deploy access first')
    agent_image()
    image_signature()
    pq_program(conn, name, INSTALL_OLD)
    return name


def start_install(db: Database, host: str, actor: str, install_podman: bool = False, accept_new_key: bool = False) -> str:
    """install() in a background thread: pulling an image, or installing Podman, takes longer than a web request should. Returns the
    group id, which the UI polls as it polls a deploy."""
    conn = db.connect()
    try:
        name = deploy.canonical(conn, host)
        row = get(conn, name)
        if row and row['enabled'] and row['state'] in ('needs-podman', 'failed', 'removed', 'wiped'):
            _save(conn, name, actor, state='on', detail='')      # so that whoever polls sees this install's end, not the last one's
    finally:
        conn.close()
    return deploy.start_task(db, name, 'agent', 'install', actor,
                             lambda gid: install(db, name, actor, install_podman=install_podman, accept_new_key=accept_new_key, group_id=gid))


# ── setting an enrolled agent up again ──────────────────────────────
SETTING_UP = 'being set up again: the setup, then its plugins applied again'


def setup_again_precheck(conn, host: str) -> str:
    """What setting the agent up again is refused for without touching the host, for the web route and the command line alike: no
    agent enrolled (Install is the action there), a wiped one (an admin enrolls it again), or a release missing the image, its
    signature or a storageforge-agentctl that reads ML-DSA-87 for the host's kind of machine. A monitoring-only host is set up by hand
    and passes here: agentmonitor.adopt_again takes the line its setup printed. Returns the host's name."""
    name = deploy.canonical(conn, host)
    row = get(conn, name)
    if not row or not row['enabled'] or not row['fingerprint'] or row['state'] not in ('running', 'stopped', 'wiped'):
        if row and row.get('mode') == 'monitoring':
            raise AgentError(f'{name} has no agent enrolled: run its setup by hand and adopt the host from the line it prints (Adopt host '
                             'on its line under Keys → Agents)')
        raise AgentError(f'{name} has no agent enrolled: Install sets one up')
    if row['state'] == 'wiped':
        raise AgentError(f'the agent on {name} was wiped: an admin enrolls it again', 'wiped')
    if row.get('mode') != 'monitoring' and not deploy.ready(conn, name):
        raise AgentError(f'{name} has no deploy access any more, and the agent is set up again through it: set up deploy access first')
    agent_image()
    image_signature()
    pq_program(conn, name, 'setting the agent up again with it would change nothing')
    return name


ANOTHER_CONTROLLER_HOW = ('Remove on its line under Keys → Agents, then Install with the new controller key accepted; or storageforge-index agent '
                          'remove {host}, then storageforge-index agent install {host} --accept-new-key')


def _refusal_advice(output: str | None, name: str) -> str:
    """What to do after the setup's own words, where those name an action Set up again does not take: it never accepts another
    controller's key (setup exit 7), and Install refuses an agent that is enrolled."""
    if 'another controller pinned for its agent' in (output or ''):
        return ('. Set up again never takes another controller\'s key: remove the agent, then install it again with the new key '
                'accepted (' + ANOTHER_CONTROLLER_HOW.format(host=name) + ')')
    return ''


def no_manifest(conn, name: str) -> str:
    """What an enrolled agent with no manifest is told to do: it runs nothing until one is applied, which saving its Plugins does."""
    then = ('set the agent up again first (' + SETUP_AGAIN_HOW.format(host=name) + '), then ') if old_agentctl(conn, name) else ''
    return f'the agent on {name} has no manifest, so it runs nothing until its Plugins are saved: {then}save its Plugins'


def _aside(name: str, manifest: dict, held_sha: str | None, stale: str | None = None, earlier: dict | None = None,
           behind: int | None = None) -> str:
    """What the setup found, in words, where it was not this controller's own copy: another manifest, set aside, or none, with what
    can really have left it there. held_sha: the digest of what agent_deliveries holds once the setup has run, which, when it is the one
    set aside, is there but not a copy this controller can vouch for (in_force_copy); stale: it is one it vouches for, and the setup
    carried no signature for it, because the setup run by hand was written before it was applied ('by-hand'), or because an apply
    beside a setup made through deploy access changed the copy after the setup was made from it ('beside'); behind: the counter of the
    copy held here, one it vouches for, where the manifest set aside is another with a lower counter;
    earlier: what an earlier Set up again set aside (agents.manifest_aside), where no apply has put a manifest in place since."""
    if manifest['outcome'] == 'none' and earlier:
        # the host is as that Set up again left it: still no manifest, which is no state Install leaves, and is said until an apply lands
        if earlier['outcome'] == 'none':
            return (f'{name} still holds no manifest: an earlier Set up again found none there where this controller had recorded one, and no '
                    'apply has put one in place since')
        return (f'{name} still holds no manifest: an earlier Set up again set aside the one it ran (sha256 {earlier["sha256"] or "not named"}, '
                f'counter {earlier["counter"] if earlier["counter"] is not None else "not named"}; {SET_ASIDE} on the host), and no apply has '
                'put one in its place since')
    if manifest['outcome'] == 'none':
        return f'{name} holds no manifest'
    counter = manifest['counter'] if manifest['counter'] is not None else 'not named'
    if stale:
        why = ('the setup run there by hand was written before it was applied (it carried no signature for it)' if stale == 'by-hand' else
               'an apply beside the setup, such as a Plugins save while it ran, changed this controller\'s copy after the setup was made from it '
               '(it carried no signature for this one)')
        return (f'{name} ran this controller\'s own manifest (sha256 {manifest["sha256"]}, counter {counter}), but {why}, so the setup set it '
                f'aside ({SET_ASIDE} on the host) rather than leave it behind signers that refuse it')
    if manifest['sha256'] == held_sha:
        # the very bytes held here, which in_force_copy does not vouch for now either (stale is where it does): a lost answer never leaves
        # these, since it leaves the host running a manifest whose delivery was put back, and an apply beside the setup leaves a copy it
        # vouches for, so the cause is the copy itself
        whose = ('whose copy here does not verify as this controller\'s own signature for this agent and machine',
                 'its stored signature is not this controller\'s, or it names another agent or machine than the ones on record, which a '
                 'changed database row or another agent\'s or machine\'s copy leaves')
    elif behind is not None:
        # the host is behind a copy of this controller's own, which no lost answer leaves (it leaves the host ahead of the delivery put
        # back), nor a database restored from before (it holds an older copy): that copy's apply had not put it there when the setup looked
        whose = ('older than the copy this controller holds', f'its copy has counter {behind}, and the host was not running it when the setup '
                 'looked: an apply of it still under way beside the setup, or one the controller was stopped during, leaves this, and so does '
                 'the host restored from before that apply')
    else:
        # apply puts the delivery back when its answer is lost, in this release as in v0.6.11, since it cannot tell that from a refusal
        whose = ('this controller holds no copy of', 'an apply whose answer never came back leaves this, and so does this controller\'s '
                 'database restored from before an apply')
    return (f'{name} ran a manifest {whose[0]} (sha256 {manifest["sha256"]}, counter {counter}; {whose[1]}), so the setup set it aside '
            f'({SET_ASIDE} on the host) rather than leave it behind signers that refuse it')


def _runs_nothing(plugins: list[str]) -> str:
    last = f' (the plugins this controller last applied there: {", ".join(plugins)})' if plugins else ''
    return f'the agent is enrolled with no manifest and runs nothing until its Plugins are saved{last}'


def again_plugins(conn, name: str) -> tuple[list[tuple[bytes, str, str]], list[str]]:
    """The plugins on record for the host (plugins_of: its last manifest's, or those kept while one set aside stands unreplaced), from
    the release as it is now, as saving its Plugins unchanged would send them; and the names the release no longer has, which are
    left out (and said) rather than holding the setup up."""
    arch, chosen, gone = host_arch(conn, name), [], []
    for plugin in plugins_of(conn, name):
        try:
            chosen.append(release_plugin(arch, plugin))
        except AgentError:
            gone.append(plugin)
    return chosen, gone


def _twin_named(conn, text: str) -> str | None:
    """The hex SHA-256 of this vault's ML-DSA twin when the setup's adopt line (in text) says the host pinned it, else None."""
    found = ADOPT_PQ_RE.findall(text or '')
    twin = pqsign.twin_public(conn, SIGNING_KEY)
    return found[-1] if found and twin and found[-1] == pqsign.sha256_hex(twin) else None


def finish_setup_again(db: Database, conn, name: str, row: dict, actor: str, text: str, how: str, outcome: dict | None,
                       resigned: dict | None = None, group_id: str | None = None) -> dict:
    """After the setup ran on an enrolled host (through deploy access, or by hand on a monitoring-only host). text: its output, or the
    line an admin pasted; outcome: what it said became of the manifest there (setup_outcome, adopt_outcome); row: the agent's row as
    it was when the setup was made (deploy) or the line was taken (adopt-line); resigned: the copy it was handed signed again
    (resigned_in_force), where the controller made the script just now. A setup run by hand that signed again has its copy signed
    again here too, for the receiver to hand out with the signers it pinned.

    A line that names no twin of this vault, or says no outcome the controller can stand behind, is refused before anything is
    recorded, so a pin already on record is never taken back to Ed25519 alone. Then the controller's twin is recorded, the records
    follow the outcome, and the agent's plugins are applied again, which pins its ML-DSA-87 key and moves it to the current image.
    signed-again: the manifest in force is this controller's own copy, by its digest. set-aside or none: the host holds no manifest, so
    the agent is enrolled and runs nothing; its records say so (no manifest_sha, no delivery), and the apply is what puts a manifest in
    place. Where none follows (a stopped agent) or it fails, the agent's line says so, and to save its Plugins. What was set aside, and
    the plugins on record then, are kept (agents.manifest_aside) until an apply puts a manifest in place: the delivery that named them
    is gone, and saving its Plugins unchanged, a later Set up again and the line all go on from them.

    Nothing serialises a setup made through deploy access with an apply beside it (a Plugins save while it runs), so the setup is judged
    by the copy it was handed, and what is said and recorded follows the records and the agent's state as they are once it has run: a
    copy that apply changed is said as such, never as one that does not verify or that this controller holds none of, the records of
    a manifest that apply put in place after the setup looked stand (the host runs it), and an agent that apply started is applied to."""
    # what to do instead: a setup run by hand is run again from what this controller hands out now; one made here is made again
    again = ('run the setup this controller hands out now, and give its last line' if how == 'adopt-line' else
             'set it up again (' + SETUP_AGAIN_HOW.format(host=name) + ')')
    if not _twin_named(conn, text):
        raise AgentError(f'{name}: the setup did not say it pinned {PQ_KEY} of this vault (its storageforge-agent-adopt line names no '
                         f'mldsa87= of it), so nothing was recorded: {again}')
    if outcome is None:
        raise AgentError(f'{name}: the setup did not say what became of the manifest on the host (its {MANIFEST_LINE.strip()} line, or manifest= '
                         f'on its storageforge-agent-adopt line), so nothing was recorded: {again}')
    held = conn.scalar('SELECT manifest FROM agent_deliveries WHERE host = :h', {'h': name})
    held_sha = hashlib.sha256(held.encode()).hexdigest() if held else None
    earlier = aside_of(conn.scalar('SELECT manifest_aside FROM agents WHERE host = :h', {'h': name}))
    if outcome['outcome'] == 'signed-again' and how == 'deploy':
        # made here just now: the copy it was handed is known, whatever an apply beside it has put in agent_deliveries since
        if not resigned or resigned['sha'] != outcome['sha256']:
            raise AgentError(f'{name}: the setup said it signed again a manifest ({outcome["sha256"]}) that is not the copy this controller handed it, '
                             f'so nothing was recorded: {again}', manifest=outcome, resigned=resigned)
        outcome = outcome | {'counter': resigned['counter']}
    elif outcome['outcome'] == 'signed-again':
        with Vault(db, conn).unlock() as v:
            copy = in_force_copy(v, conn, name)
            if copy and copy['sha'] == outcome['sha256'] and not resigned:
                # set up by hand: the signature the host got was made at the download, and the controller kept none of it. The receiver
                # hands the agent its copy, which the agent checks against the signers pinned now: it gets one over the same bytes
                resigned = resigned_in_force(v, conn, name)
        if not copy or copy['sha'] != outcome['sha256'] or (resigned and resigned['sha'] != outcome['sha256']):
            raise AgentError(f'{name}: the setup said it signed again a manifest ({outcome["sha256"]}) that is not the copy this controller handed it, '
                             f'so nothing was recorded: {again}', manifest=outcome, resigned=resigned)
        outcome = outcome | {'counter': copy['counter']}
    elif resigned and outcome['sha256'] == resigned['sha']:
        raise AgentError(f'{name}: the setup said it set aside the very manifest it was handed signed again ({outcome["sha256"]}), so nothing was '
                         f'recorded: {again}', manifest=outcome, resigned=resigned)
    stale, behind = None, None
    if outcome['outcome'] == 'set-aside' and held_sha:
        with Vault(db, conn).unlock() as v:
            copy = in_force_copy(v, conn, name)
        if copy and outcome['sha256'] == held_sha:
            # its own copy now, which the setup carried no signature for (it would have signed it again): a setup run by hand carries the
            # copy as it was when it was downloaded, and an apply since makes it stale; one made here was handed the copy as it was then,
            # and only an apply beside it changes that into one this controller vouches for
            stale = 'by-hand' if how == 'adopt-line' else 'beside'
        elif copy and outcome['counter'] is not None and outcome['counter'] < copy['counter']:
            behind = copy['counter']          # the host runs an older manifest than its own copy here
    now = get(conn, name) or row
    # an apply beside a setup made here recorded its manifest in force since the setup was made, and it is not the one the setup found:
    # it reached the host after the setup looked there (before, the setup would have found that very manifest), so the host runs it
    landed = how == 'deploy' and outcome['outcome'] != 'signed-again' and held_sha is not None and held_sha != outcome['sha256'] \
        and now.get('manifest_sha') == held_sha and row.get('manifest_sha') != held_sha
    controller = record_pq(conn, name, text, actor)
    chosen, gone = again_plugins(conn, name)
    in_place = outcome['outcome'] == 'signed-again' or landed
    aside, kept, before, empty = None, None, [], not in_place      # empty: the host holds no manifest now
    if in_place:
        if held_sha == outcome['sha256']:
            # still those very bytes here, else an apply beside the setup has replaced them since, and what it recorded stands
            if resigned:          # what the receiver hands the agent carries a signature the signers pinned now take, as the host's does
                conn.execute('UPDATE agent_deliveries SET signature = :s WHERE host = :h', {'s': resigned['signature'], 'h': name})
            _save(conn, name, actor, manifest_sha=outcome['sha256'], manifest_aside=None)
    else:
        before = plugins_of(conn, name)          # its delivery's, or what an earlier Set up again kept of them
        conn.execute('DELETE FROM agent_deliveries WHERE host = :h', {'h': name})
        _save(conn, name, actor, manifest_sha=None)
        if outcome['counter']:
            # apply raises the counter for every manifest it signs, taken or not, so the one set aside is at or below it already; a counter
            # brought back (the controller's database restored from before) is raised past it, or the host would refuse every apply
            conn.execute('UPDATE agents SET counter = :c WHERE host = :h AND counter < :c', {'c': outcome['counter'], 'h': name})
        if outcome['outcome'] == 'set-aside' or row.get('manifest_sha') or held or earlier:
            # said, where the host's state is not the one on record here; none where none was recorded either (its first apply failed)
            # is as Install leaves an agent, and the apply that follows is all there is to it. Kept until an apply lands, with the plugins
            # on record: the delivery was their only record, and none, as this leaves the host for a later Set up again, is no Install state
            kept = earlier if outcome['outcome'] == 'none' and earlier else outcome
            _save(conn, name, actor, manifest_aside=json.dumps({'outcome': kept['outcome'], 'sha256': kept['sha256'], 'counter': kept['counter'],
                                                                'plugins': before}))
            aside = _aside(name, outcome, held_sha, stale, earlier if kept is earlier else None, behind)
    nothing = f'{aside}: {_runs_nothing(before)}' if aside else ('T' + _runs_nothing(before)[1:] if empty else None)
    if now['state'] == 'stopped':          # as it is now: an apply beside the setup starts a stopped agent
        # an apply makes the container again and starts it: a stopped agent stays stopped, and is applied to once it is started
        mldsa = 'pinned' if now.get('mldsa_key') else 'none'
        if empty:
            # no "start it": with no manifest in place that is no step forward, and saving its Plugins starts it as it applies them
            warning = f'{nothing}. It is stopped, so nothing was applied: save its Plugins, which puts a manifest in place and starts it'
        else:
            warning = None if now.get('mldsa_key') else ('the agent is stopped, so its plugins were not applied again and its ML-DSA-87 key is not '
                                                         'pinned yet: start it, then save its Plugins')
        applied, gone = {'state': 'stopped', 'mldsa': mldsa, 'warning': warning}, []
    else:
        try:
            applied = apply(db, name, chosen, actor=actor, group_id=group_id)
        except AgentError as exc:
            if empty:
                raise AgentError(f'{name} was set up again, and the controller\'s ML-DSA-87 key is pinned there now. {nothing}. '
                                 f'Applying its plugins again failed: {exc}. Save its Plugins to put a manifest in place', exc.code, outcome,
                                 resigned) from None
            raise AgentError(f'{name} was set up again, and the controller\'s ML-DSA-87 key is pinned there now, but its plugins were not '
                             f'applied again: {exc}. Save its Plugins to apply them', exc.code, outcome, resigned) from None
        if aside:
            # the apply replaced it, with the plugins on record here, which need not be the ones the manifest set aside named
            where = 'in its place' if kept['outcome'] == 'set-aside' else 'in place'
            applied = applied | {'warning': '; '.join(w for w in (f'{aside}; applying its plugins again put manifest {applied["counter"]} {where}, '
                                                                  f'with the plugins this controller held on record ({", ".join(before) or "none"}): '
                                                                  'look at its Plugins', applied.get('warning')) if w)}
    warnings = [w for w in (applied.get('warning'), f'the release has no plugin {", ".join(gone)} any more: it was left out' if gone else None) if w]
    # what is to be done still stays on the agent's line, where the page reads how a set-up-again job ended (it has no other answer)
    _save(conn, name, actor, detail=('set up again: ' + '; '.join(warnings)) if warnings else '')
    out = {'host': name, 'state': applied['state'], 'controller_mldsa': controller['mldsa_sha256'] if controller else None,
           # plugins: what the manifest in place names, none where there is none (the ones on record are in the warning and under Plugins)
           'mldsa': applied.get('mldsa'), 'mldsa_key': _mldsa_fp((get(conn, name) or {}).get('mldsa_key')),
           'plugins': agentwatch.plugins_by_host(conn, name).get(name, []), 'manifest': outcome, 'warning': '; '.join(warnings) or None}
    _audit(db, conn, actor, 'agent.setup-again', 'ok', name, row['fingerprint'],
           {'how': how, 'controller_mldsa': out['controller_mldsa'], 'mldsa': out['mldsa'], 'mldsa_key': out['mldsa_key'], 'plugins': out['plugins'],
            'left_out': gone, 'manifest': outcome, 'resigned': _resigned(resigned),
            'aside': aside_of(conn.scalar('SELECT manifest_aside FROM agents WHERE host = :h', {'h': name}))})
    return out


def _resigned(resigned: dict | None) -> dict | None:
    """Which manifest the controller signed again for a setup, as the audit log names it."""
    return {'sha256': resigned['sha'], 'counter': resigned['counter']} if resigned else None


def setup_again(db: Database, host: str, actor: str | None = None, group_id: str | None = None) -> dict:
    """Set an enrolled agent up again in place, through the host's deploy access: the setup (idempotent) installs this release's
    storageforge-agentctl, pins the controller's ML-DSA-87 twin beside its Ed25519 key and decides about the manifest on the host (signed
    again where it is the copy of this controller's own it was handed, else set aside), then the agent's plugins are applied again. The
    agent keeps its identity: nothing is enrolled, its pinned keys stay. accept_new_key is never given, so a host that pinned another
    controller is refused with the setup's own words. A monitoring-only host is set up by hand (agentmonitor.adopt_again)."""
    actor = actor or actor_name()
    conn = db.connect()
    name, row, resigned = deploy.canonical(conn, host), None, None
    try:
        name = setup_again_precheck(conn, name)
        row = get(conn, name)
        if row.get('mode') == 'monitoring':
            raise AgentError(f'{name} is monitoring only: run the setup on it by hand (Set up again, Get setup instructions) and paste the line '
                             'it prints into Set up again')
        program = agentctl_program(host_arch(conn, name))
        with Vault(db, conn).unlock() as v:
            signing_pub, login_pub = ensure_keys(v)
            mldsa_pub = ensure_pq_key(v)
            resigned = resigned_in_force(v, conn, name)
        script = setup_script(signing_pub, login_pub, program, mldsa_pub=mldsa_pub, in_force=(resigned['sha'], resigned['signature']) if resigned else None)
        r = deploy.run(db, name, script, kind='agent', ref='setup', mode='apply', actor=actor, group_id=group_id, data=program)
        if r['status'] != 'ok':
            raise AgentError(f'{name}: the setup did not finish: ' + (r['output'] or '').strip()[-600:] + _refusal_advice(r['output'], name),
                             manifest=setup_outcome(r['output']))
        return finish_setup_again(db, conn, name, row, actor, r['output'], 'deploy', setup_outcome(r['output']), resigned, group_id=group_id)
    except Exception as exc:
        # the agent stays enrolled and in its state: what went wrong is said on its line, where start_setup_again said it was running
        if row or (get(conn, name) or {}).get('detail') == SETTING_UP:
            _save(conn, name, actor, detail=f'set up again: {exc}')
        _audit(db, conn, actor, 'agent.setup-again', 'failed', name, (row or {}).get('fingerprint'),
               {'how': 'deploy', 'error': str(exc)[:500], 'manifest': getattr(exc, 'manifest', None),
                'resigned': _resigned(getattr(exc, 'resigned', None) or resigned)})
        raise
    finally:
        conn.close()


def start_setup_again(db: Database, host: str, actor: str) -> tuple[str, str]:
    """setup_again() in a background thread, as an install runs (start_install). Returns the group id and the detail its line shows
    until it ends: the end replaces it with nothing, or with what went wrong."""
    conn = db.connect()
    try:
        name = setup_again_precheck(conn, host)
        _save(conn, name, actor, detail=SETTING_UP)
    finally:
        conn.close()
    return deploy.start_task(db, name, 'agent', 'setup-again', actor, lambda gid: setup_again(db, name, actor, group_id=gid)), SETTING_UP
