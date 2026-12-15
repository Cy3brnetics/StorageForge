"""Remove an old share from a host's own config: an /etc/exports line or an smb.conf [section] the controller did not write.

A share the scan finds in the host's own config can be taken over (shares.save_export, takeover) or removed. Removing it puts
an entry in the host's saved design, under 'share_removals', with the exact lines the last scan read for it. The next shares
deploy (shares.script, remove_old in its Bash) backs the file up, takes out exactly those lines, reloads the NFS or Samba
server and checks the share is gone. It matches on the lines' content, never on their numbers: a file that changed since the
scan is refused, and a share that is gone already is reported and left. Once a deploy has run it on the server, the entry
is dropped from the design (prune).

The lines are kept base64-encoded: an exports line may hold a quote or a tab, which a design may not (blueprint.check_text).
"""
from __future__ import annotations

import base64
import json
import re
import time

from .db import Conn, loads
from .moves import find_host, hosts
from .payloads import parse_nfs_exports, parse_smb_conf, share_key
from .remote import unoctal

KEY = 'share_removals'
OWN_NFS, OWN_SMB = '/etc/exports.d/storageforge.exports', '/etc/samba/storageforge.conf'
OWN_FILES = (OWN_NFS, OWN_SMB)             # the controller's own: every shares deploy writes them whole, from the design
ZFS_FILE = '/etc/exports.d/zfs.exports'
SMB_FILE = '/etc/samba/smb.conf'
REDACTED = '**removed**'                   # hostconfig.REDACTED: a line the scan keeps without its secret


def _enc(lines: list[str]) -> str:
    return base64.b64encode('\n'.join(lines).encode('utf-8', 'surrogateescape')).decode() if lines else ''


def _dec(s: str) -> list[str]:
    return base64.b64decode(s).decode('utf-8', 'surrogateescape').split('\n') if s else []


def _proto(e: dict) -> str:
    return share_key(e)[0]


def _ref(e: dict) -> str:
    """What names the share in its config: the path for NFS, the section name for SMB (as written: Samba compares it ignoring case)."""
    k = share_key(e)
    return str(e.get('name') or '').strip() if k[0] == 'SMB' else k[1] if k[0] == 'NFS' else ''


# ── reading the host's own config, as the last scan copied it ──────────────────────────────────────────────────────────────

def _nfs_path(entry: str) -> tuple[str, str]:
    """An exports entry's path, as the deploy's awk reads it (take_nfs): quoted, or the first field. Also the path as written."""
    s = entry.lstrip(' \t')
    if s.startswith('"'):
        end = s.find('"', 1)
        raw = s[:end + 1] if end > 0 else s
        p = s[1:end] if end > 0 else s[1:]
    else:
        raw = re.split(r'[ \t]', s, maxsplit=1)[0]
        p = raw
    return (p.replace('\\040', ' ').rstrip('/') or '/'), raw


def nfs_entries(text: str) -> list[dict]:
    """Every export of an exports file: its physical lines (a line ending in \\ goes on in the next) and its path."""
    lines, out, i = text.split('\n'), [], 0
    if lines and lines[-1] == '':
        lines.pop()                       # the newline that ends the file is not a line
    while i < len(lines):
        s = lines[i].lstrip(' \t')
        if not s or s.startswith('#'):
            i += 1
            continue
        block = [lines[i]]
        while block[-1].endswith('\\') and i + len(block) < len(lines):
            block.append(lines[i + len(block)])
        path, raw = _nfs_path(lines[i])
        out.append({'lines': block, 'path': path, 'raw': raw})
        i += len(block)
    return out


def smb_sections(text: str) -> list[dict]:
    """Every [section] of an smb.conf: its header and the lines up to the next one, less the blank and comment lines at its end
    (those usually say what the next section is)."""
    lines, out, cur = text.split('\n'), [], None
    if lines and lines[-1] == '':
        lines.pop()
    for line in lines:
        m = re.match(r'^[ \t]*\[[ \t]*(.*?)[ \t]*\][ \t]*$', line)
        if m:
            cur = {'name': m.group(1), 'lines': [line]}
            out.append(cur)
        elif cur:
            cur['lines'].append(line)
    for s in out:
        while len(s['lines']) > 1 and (not s['lines'][-1].strip() or s['lines'][-1].lstrip()[:1] in '#;'):
            s['lines'].pop()
    return out


def _nfs_without(entry: dict, clients: set[str]) -> list[str] | None:
    """The entry with the named clients taken out: one line, or none when no client is left. None: it has none of them."""
    joined = ' '.join(x[:-1] if x.endswith('\\') else x for x in entry['lines'])
    s = joined.lstrip(' \t')
    lead = joined[:len(joined) - len(s)]
    rest = s[len(entry['raw']):].split()
    keep = [t for t in rest if t.startswith('-') or (t.partition('(')[0] or '*') not in clients]
    if len(keep) == len(rest):
        return None
    if not any(not t.startswith('-') for t in keep):
        return []
    return [f'{lead}{entry["raw"]} {" ".join(keep)}']


def _configs(conn: Conn, srv: dict) -> tuple[dict | None, dict]:
    inv = loads(conn.scalar('SELECT inventory_json FROM hosts WHERE host_id = :h', {'h': srv['id']})) or {}
    return inv.get('configs'), inv


def plan(conn: Conn, srv: dict, share: dict, clients: list[str] | None = None) -> dict:
    """What removing the share takes out of the host's own config: {'edits': [{'file', 'old', 'new'}], 'reason'}. reason says why
    it cannot be removed this way (and edits is empty), or is ''. A share only in the controller's own file (an earlier install
    wrote it, and this design does not hold it) has no edits and 'own_file': the deploy writes that file again without it."""
    configs, _inv = _configs(conn, srv)
    p, ref = _proto(share), _ref(share)
    no = lambda why: {'edits': [], 'reason': why}                                       # noqa: E731
    if p not in ('NFS', 'SMB'):
        return no(f'{share.get("protocol") or share.get("proto") or "this protocol"} shares are not removed from a host\'s config here: '
                  'only NFS exports and SMB shares')
    if not ref or '\n' in ref:
        return no('the share has no path or name to find it by')
    if not configs:
        return no('the last scan did not copy the host\'s config files: scan it again over SSH, then remove it')
    files, unreadable = configs.get('files') or {}, configs.get('unreadable') or []
    edits = []
    own = lambda f: (no(f'it is in the controller\'s own file {f}, which holds whole shares: remove it for every client, or Edit '  # noqa: E731
                        'to take it over and change its clients') if clients else {'edits': [], 'reason': '', 'own_file': f})
    if p == 'NFS':
        if '\\' in ref.replace('\\040', ''):
            return no('its path has escapes the deploy cannot match exactly: take it out by hand')
        names = sorted(f for f in files if f == '/etc/exports' or f.startswith('/etc/exports.d/'))
        in_own = False
        for f in names:
            hits = [e for e in nfs_entries(files[f]) if e['path'] == ref]
            if not hits:
                continue
            if f == ZFS_FILE:
                return no('ZFS exports it from the dataset\'s sharenfs property: run zfs set sharenfs=off on that dataset')
            if f in OWN_FILES:
                in_own = True
                continue
            for e in hits:
                new = _nfs_without(e, set(clients)) if clients else []
                if new is None:
                    continue                                                           # none of those clients on this line
                edits.append({'file': f, 'old': e['lines'], 'new': new})
        closed = [f for f in unreadable if f == '/etc/exports' or f.startswith('/etc/exports.d/')]
        if not edits and in_own:
            return own(OWN_NFS)
        if not edits:
            if clients and any(e['path'] == ref for f in names for e in nfs_entries(files[f])):
                return no('none of those clients is on its lines in the host\'s exports')
            return no(f'the last scan could not read {", ".join(closed)}: let the scan user read it, scan again, then remove it' if closed
                      else 'it is not in /etc/exports or /etc/exports.d as the last scan read them (exported by hand with exportfs?)')
    else:
        where = [f for f, t in files.items() if f.startswith('/etc/samba/') and f not in OWN_FILES
                 and any(s['name'].lower() == ref.lower() for s in smb_sections(t))]
        if SMB_FILE not in where:
            if OWN_SMB in files and any(s['name'].lower() == ref.lower() for s in smb_sections(files[OWN_SMB])):
                return own(OWN_SMB)
            if where:
                return no(f'it is in {where[0]}, which the controller does not edit: take it out there by hand')
            if SMB_FILE in unreadable:
                return no(f'the last scan could not read {SMB_FILE}: let the scan user read it, scan again, then remove it')
            return no(f'it is not in {SMB_FILE} as the last scan read it (a registry share? net conf delshare removes those)')
        for s in smb_sections(files[SMB_FILE]):
            if s['name'].lower() == ref.lower():
                if any(REDACTED in x for x in s['lines']):
                    return no('its section has a password line the scan does not keep, so it cannot be matched exactly: take it out by hand')
                edits.append({'file': SMB_FILE, 'old': s['lines'], 'new': []})
    return {'edits': edits, 'reason': ''}


def _found(conn: Conn, srv: dict) -> list[dict]:
    """The NFS and SMB shares the last scan found, as the shares manager shows them."""
    _c, inv = _configs(conn, srv)
    return [dict(s, fromScan=True) for s in parse_nfs_exports(inv.get('nfs') or '') + parse_smb_conf(inv.get('smb') or '')]


def queued(bp: dict | None) -> list[dict]:
    return [r for r in (bp or {}).get(KEY) or [] if isinstance(r, dict)]


def _is(r: dict, share: dict) -> bool:
    return share_key(r) == share_key(share)


def _designed(bp: dict) -> set:
    """The keys of the shares the design holds: each under its own key, and a taken-over one under the old share's too (renamed,
    the old one is still on the host until the deploy; the new one is in the controller's own file after it)."""
    from .payloads import is_designed
    ex = [x for x in bp.get('exports') or [] if is_designed(x)]
    return {share_key(x) for x in ex} | {share_key(x['takeover']) for x in ex if isinstance(x.get('takeover'), dict)}


def listing(conn: Conn, host: str) -> dict:
    """The shares in the host's own config the scan found, each with whether it can be removed (and why not), the lines that would
    go, and whether a removal is queued in the design already."""
    from .graph import stored_blueprint
    from .payloads import is_designed
    srv = find_host(hosts(conn), host)
    if not srv:
        raise LookupError(f'{host} has not been scanned')
    bp = stored_blueprint(conn, srv['name']) or {}
    designed = _designed(bp)
    q = queued(bp)
    out = []
    for s in _found(conn, srv):
        if share_key(s) in designed:
            continue                                  # deployed by the controller, or taken over: the design holds it
        r = next((x for x in q if _is(x, s)), None)
        pl = {'edits': r['edits'], 'reason': ''} if r else plan(conn, srv, s)
        if r and not r['edits']:
            pl['own_file'] = OWN_SMB if _proto(r) == 'SMB' else OWN_NFS
        out.append({'protocol': s['protocol'], 'name': s['name'], 'path': s['path'], 'clients': s.get('clients') or '',
                    'queued': bool(r), **({'only_clients': r['clients']} if r and r.get('clients') else {}),
                    'removable': not pl['reason'], 'reason': pl['reason'], **({'own_file': pl['own_file']} if pl.get('own_file') else {}),
                    'edits': [{'file': e['file'], 'old': _dec(e['old']) if r else e['old'], 'new': _dec(e['new']) if r else e['new']}
                              for e in pl['edits']]})
    return {'host': srv['name'], 'shares': out}


def queue(db, conn: Conn, host: str, shares_in: list[dict], actor: str) -> dict:
    """Put a removal of each share in the host's design. A share is {'protocol', 'name', 'path'} and may name 'clients': for an NFS
    export, only those clients' entries go, and the line stays for the rest. All of them or none: one that cannot be removed
    refuses the lot."""
    from . import blueprint, graph
    from .payloads import is_designed
    srv = find_host(hosts(conn), host)
    if not srv:
        raise LookupError(f'{host} has not been scanned')
    if not shares_in or not isinstance(shares_in, list) or len(shares_in) > 200:
        raise ValueError('give the shares to remove')
    found = _found(conn, srv)
    bp = graph.stored_blueprint(conn, srv['name']) or blueprint.from_index(conn, srv['name'])
    q = bp.setdefault(KEY, [])
    designed = _designed(bp)
    added, seen = [], set()
    for want in shares_in:
        if not isinstance(want, dict):
            raise ValueError('each share is {protocol, name, path}')
        clients = want.get('clients') or None
        if clients is not None:
            if not isinstance(clients, list) or not all(isinstance(c, str) and c and not re.search(r'\s', c) for c in clients):
                raise ValueError('clients is a list of the client names as the exports line writes them')
            if _proto(want) != 'NFS':
                raise ValueError('only an NFS export can be removed for some of its clients')
        s = next((x for x in found if share_key(x) == share_key(want)), None)
        label = f'{_proto(want)} {_ref(want) or "?"}'
        if not s:
            raise LookupError(f'{srv["name"]} has no {label} in its own config as the last scan found it: scan again')
        if share_key(s) in seen:
            raise ValueError(f'{label} is named twice')
        seen.add(share_key(s))
        if share_key(s) in designed:
            raise ValueError(f'{label} is in {srv["name"]}\'s design: remove it there')
        if any(_is(x, s) for x in q):
            raise ValueError(f'{label} is already removed from the design: deploy {srv["name"]}\'s shares to take it off the host')
        pl = plan(conn, srv, s, clients)
        if pl['reason']:
            raise ValueError(f'{label} cannot be removed here: {pl["reason"]}')
        added.append({'protocol': _proto(s), 'name': s['name'], 'path': s['path'], **({'clients': sorted(set(clients))} if clients else {}),
                      'edits': [{'file': e['file'], 'old': _enc(e['old']), 'new': _enc(e['new'])} for e in pl['edits']],
                      'by': actor, 'at': int(time.time())})
    q.extend(added)
    bp.setdefault('metadata', {})['host'] = (bp.get('metadata') or {}).get('host') or srv['name']
    graph.store_blueprint(conn, bp)
    graph.rebuild_host(db, conn, srv['name'])
    return {'host': srv['name'], 'queued': [{k: r[k] for k in ('protocol', 'name', 'path')} for r in added]}


def unqueue(db, conn: Conn, host: str, share: dict) -> dict:
    """Keep the share after all: its removal leaves the design, and the next deploy does not touch it."""
    from . import graph
    srv = find_host(hosts(conn), host)
    name = srv['name'] if srv else host
    bp = graph.stored_blueprint(conn, name)
    q = queued(bp)
    gone = [r for r in q if _is(r, share)]
    if not gone:
        raise LookupError(f'{name} has no removal of {_proto(share)} {_ref(share)} in its design')
    bp[KEY] = [r for r in q if not _is(r, share)]
    if not bp[KEY]:
        bp.pop(KEY)
    graph.store_blueprint(conn, bp)
    if srv:
        graph.rebuild_host(db, conn, name)
    return {'host': name, 'kept': {k: gone[0][k] for k in ('protocol', 'name', 'path')}}


def drop_for_takeover(bp: dict, share: dict) -> None:
    """Taking the share over instead: its removal goes (shares.save_export)."""
    if bp.get(KEY):
        bp[KEY] = [r for r in queued(bp) if not _is(r, share)]
        if not bp[KEY]:
            bp.pop(KEY)


def for_hash(bp: dict | None, drop: list[dict] | None = None) -> list[dict]:
    """What a deploy does about them, for shares.design_hash: who queued it and when is not."""
    gone = {json.dumps(x, sort_keys=True) for x in drop or []}
    out = [{k: r.get(k) for k in ('protocol', 'name', 'path', 'clients', 'edits')} for r in queued(bp)]
    return [x for x in out if json.dumps(x, sort_keys=True) not in gone]


def prune(conn: Conn, host: str, done: list[dict]) -> None:
    """After a deploy ran them on the server: the removals it carried leave the design. One queued since stays."""
    from .graph import store_blueprint, stored_blueprint
    bp = stored_blueprint(conn, host)
    if not bp or not bp.get(KEY):
        return
    ran = {json.dumps(x, sort_keys=True) for x in done}
    bp[KEY] = [r for r in queued(bp) if json.dumps({k: r.get(k) for k in ('protocol', 'name', 'path', 'clients', 'edits')}, sort_keys=True) not in ran]
    if not bp[KEY]:
        bp.pop(KEY)
    store_blueprint(conn, bp)


# ── the deploy script's part ───────────────────────────────────────────────────────────────────────────────────────────────

def script_parts(bp: dict | None) -> tuple[str, list[str]]:
    """The Bash arrays remove_old reads, and the lines the script's header lists. RS_*: one per share; RE_*: one per edit."""
    import shlex
    q = shlex.quote
    rs = {k: [] for k in ('RS_PROTO', 'RS_KEY', 'RS_WHOLE')}
    re_ = {k: [] for k in ('RE_SHARE', 'RE_FILE', 'RE_OLD', 'RE_NEW')}
    head = []
    for i, r in enumerate(queued(bp)):
        p, ref = _proto(r), _ref(r)
        rs['RS_PROTO'].append(p)
        rs['RS_KEY'].append(ref)
        rs['RS_WHOLE'].append('0' if r.get('clients') else '1')
        files = []
        for e in r.get('edits') or []:
            re_['RE_SHARE'].append(str(i))
            re_['RE_FILE'].append(e['file'])
            re_['RE_OLD'].append('\n'.join(_dec(e['old'])))
            re_['RE_NEW'].append('\n'.join(_dec(e['new'])))
            files.append(e['file'])
        what = f'{p} {ref}' + (f' for {", ".join(r["clients"])}' if r.get('clients') else '')
        if files:
            head.append(f'#   remove {what} from {", ".join(dict.fromkeys(files))} (the host\'s own config)')
        else:
            head.append(f'#   remove {what}: {OWN_SMB if p == "SMB" else OWN_NFS} is written again without it')
    decl = '\n'.join(f'{k}=({" ".join(q(v) for v in vs)})' for k, vs in {**rs, **re_}.items())
    return decl + '\n', head


BASH = r"""
# Old shares removed from the host's own config: an export or a Samba section a scan found there, which the design says to take
# out. Matched on the exact lines the scan read (as strings: "" keeps awk from comparing numbers), never on line numbers: when the file changed since, nothing of that share is
# touched and the run fails; when the share is gone already, it says so. Each file is backed up first (backup).
RM_NFS=0 RM_SMB=0
rm_has() { # file text -> 0 when the file holds these lines, one after another, exactly
  BLK=$2 awk 'BEGIN { n = split(ENVIRON["BLK"], b, "\n") } { l[NR] = $0 }
    END { for (i = 1; i + n - 1 <= NR; i++) { for (j = 1; j <= n && l[i + j - 1] "" == b[j] ""; j++) ; if (j > n) exit 0 } exit 1 }' "$1"
}
rm_swap() { # file old new -> the file, with the first run of the old lines replaced by the new ones (none when new is empty)
  OLD=$2 NEW=$3 awk 'BEGIN { n = split(ENVIRON["OLD"], b, "\n") } { l[NR] = $0 }
    END { h = 0
          for (i = 1; i + n - 1 <= NR && !h; i++) { for (j = 1; j <= n && l[i + j - 1] "" == b[j] ""; j++) ; if (j > n) h = i }
          for (i = 1; i <= NR; i++) { if (i == h) { if (ENVIRON["NEW"] != "") print ENVIRON["NEW"]; i += n - 1; continue } print l[i] } }' "$1"
}
rm_files() { # NFS|SMB -> the host's own files that can hold such a share (not the ones this script writes, nor ZFS's)
  local root=${SF_CONF_ROOT:-} f
  if [[ $1 == SMB ]]; then [[ -f $root/etc/samba/smb.conf ]] && printf '%s\n' "$root/etc/samba/smb.conf"; return 0; fi
  [[ -f $root/etc/exports ]] && printf '%s\n' "$root/etc/exports"
  while IFS= read -r -d '' f; do          # the script runs with set -f: no globs
    [[ $f == */storageforge.exports || $f == */zfs.exports ]] || printf '%s\n' "$f"
  done < <(find "$root/etc/exports.d" -maxdepth 1 -type f -name '*.exports' -print0 2>/dev/null | sort -z)
  return 0
}
rm_count() { # NFS|SMB key file -> how many exports of that path, or [sections] of that name, the file has
  if [[ $1 == SMB ]]; then
    N=$2 awk '/^[ \t]*\[/ { h = $0; sub(/^[ \t]*\[[ \t]*/, "", h); sub(/[ \t]*\][ \t]*$/, "", h); if (tolower(h) == tolower(ENVIRON["N"])) n++ }
              END { print n + 0 }' "$3"
  else
    P=$2 awk 'cont { cont = ($0 ~ /\\$/); next }
              { l = $0; sub(/^[ \t]+/, "", l)
                if (l != "" && l !~ /^#/) {
                  if (substr(l, 1, 1) == "\"") { p = substr(l, 2); p = substr(p, 1, index(p, "\"") - 1) } else { p = l; sub(/[ \t].*/, "", p) }
                  gsub(/\\040/, " ", p); sub(/\/+$/, "", p); if (p == "") p = "/"
                  if (p == ENVIRON["P"]) n++
                  cont = ($0 ~ /\\$/)
                } }
              END { print n + 0 }' "$3"
  fi
}
rm_total() { # NFS|SMB key -> the count over every file that can hold it
  local f n=0
  while IFS= read -r f; do n=$((n + $(rm_count "$1" "$2" "$f"))); done < <(rm_files "$1")
  echo "$n"
}
rm_show() { sed 's/^/            /' <<<"$1"; }
remove_old() {
  ((${#RS_PROTO[@]})) || return 0
  section "old shares removed from the host's own config"
  local s j f edits had fixed total tmp whole
  for s in "${!RS_PROTO[@]}"; do
    local p=${RS_PROTO[$s]} k=${RS_KEY[$s]} what
    what="$p $k"; [[ $p == SMB ]] && what="SMB [$k]"
    edits=0 had=0 fixed=0
    for j in "${!RE_SHARE[@]}"; do [[ ${RE_SHARE[$j]} == "$s" ]] || continue
      f=${SF_CONF_ROOT:-}${RE_FILE[$j]}; edits=$((edits + 1))
    done
    if ((edits == 0)); then           # in the controller's own file only (an earlier install's): server_nfs/server_smb write it from the design
      ok "$what is in the controller's own file only: the server step below writes it again without it"; continue
    fi
    for j in "${!RE_SHARE[@]}"; do [[ ${RE_SHARE[$j]} == "$s" ]] || continue
      f=${SF_CONF_ROOT:-}${RE_FILE[$j]}
      if [[ -f $f ]] && rm_has "$f" "${RE_OLD[$j]}"; then had=$((had + 1))
      elif [[ -n ${RE_NEW[$j]} && -f $f ]] && rm_has "$f" "${RE_NEW[$j]}"; then fixed=$((fixed + 1)); fi
    done
    total=$(rm_total "$p" "$k")
    # the whole share: every line the scan read is still there, and nothing more of it. Some clients: their lines are there.
    whole=${RS_WHOLE[$s]}
    if ((whole ? had == edits && total == edits : had == edits)); then :
    elif ((whole && had == 0 && total == 0)); then ok "$what is not in the host's own config any more"; continue
    elif ((!whole && had == 0 && fixed == edits)); then ok "$what: those clients are not in the host's exports any more"; continue
    else
      conflict "$what: the host's config changed since the scan that found it, so nothing of it was removed. Scan the host again, then remove it again"
      continue
    fi
    for j in "${!RE_SHARE[@]}"; do [[ ${RE_SHARE[$j]} == "$s" ]] || continue
      f=${SF_CONF_ROOT:-}${RE_FILE[$j]}
      if ((APPLY)); then
        tmp=$(mktemp); rm_swap "$f" "${RE_OLD[$j]}" "${RE_NEW[$j]}" >"$tmp"
        backup "$f"; cat "$tmp" >"$f"; rm -f "$tmp"; durable "$f"
        doing "removed from ${RE_FILE[$j]} (the backup is ${RE_FILE[$j]}.storageforge-$STAMP):"
      else
        missing "would remove from ${RE_FILE[$j]}:"
      fi
      rm_show "${RE_OLD[$j]}"
      if [[ -n ${RE_NEW[$j]} ]]; then info "and put in its place:"; rm_show "${RE_NEW[$j]}"; fi
    done
    ((APPLY)) || continue
    [[ $p == NFS ]] && RM_NFS=1 || RM_SMB=1
    if [[ ${RS_WHOLE[$s]} == 1 ]] && (( $(rm_total "$p" "$k") > 0 )); then conflict "$what is still in the host's own config after the removal"; fi
  done
  ((APPLY)) || return 0
  if ((RM_NFS)) && command -v exportfs >/dev/null; then reexport; fi
  if ((RM_SMB)); then systemctl reload "$(unit_of smb smbd)" 2>/dev/null || info "could not reload Samba: it reads its config again on its own within a minute"; fi
  for s in "${!RS_PROTO[@]}"; do      # what the servers serve now: gone, unless the design serves it from this script's own file
    [[ ${RS_WHOLE[$s]} == 1 ]] || continue
    local p=${RS_PROTO[$s]} k=${RS_KEY[$s]} i mine=0
    for i in "${!E_PROTO[@]}"; do
      [[ ${E_PROTO[$i]} == "$p" ]] || continue
      if [[ $p == NFS && ${E_PATH[$i]} == "$k" ]] || [[ $p == SMB && ${E_NAME[$i],,} == "${k,,}" ]]; then mine=1; fi
    done
    ((mine)) && continue
    if [[ $p == NFS && -f ${SF_CONF_ROOT:-}/etc/exports.d/storageforge.exports ]] && (( $(rm_count NFS "$k" "${SF_CONF_ROOT:-}/etc/exports.d/storageforge.exports") > 0 )); then
      ok "$k is in the controller's own file too: the server step below writes it again without it"; continue
    elif [[ $p == SMB && -f ${SF_CONF_ROOT:-}/etc/samba/storageforge.conf ]] && (( $(rm_count SMB "$k" "${SF_CONF_ROOT:-}/etc/samba/storageforge.conf") > 0 )); then
      ok "[$k] is in the controller's own file too: the server step below writes it again without it"; continue
    fi
    if [[ $p == NFS ]] && ((RM_NFS)) && command -v exportfs >/dev/null; then
      if exportfs -s 2>/dev/null | P=$k awk '{ p = ENVIRON["P"] } index($0, p) == 1 && (length($0) == length(p) || substr($0, length(p) + 1, 1) ~ /[ \t(]/) { f = 1 } END { exit !f }'; then
        conflict "$k is still exported after exportfs -ra"
      else ok "$k is not exported any more"; fi
    elif [[ $p == SMB ]] && ((RM_SMB)) && command -v testparm >/dev/null; then
      if testparm -s 2>/dev/null | N=$k awk '/^[ \t]*\[/ { h = $0; sub(/^[ \t]*\[[ \t]*/, "", h); sub(/[ \t]*\][ \t]*$/, "", h); if (tolower(h) == tolower(ENVIRON["N"])) f = 1 } END { exit !f }'; then
        conflict "[$k] is still in Samba's config after the removal (testparm -s): is it in a file smb.conf includes?"
      else ok "[$k] is not shared any more"; fi
    fi
  done
  return 0
}
"""
