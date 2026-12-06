"""Finding restic, Borg and Kopia backups that StorageForge did not deploy (design 2026-11-27-backup-tools-design, BK-11). BACKFIND runs in
every scan as the scan user, inside the inventory script, and as root through a signed, read-only probe (backadopt.probe). It only reads.
parse() turns its lines into one dict per backup found, for adoption (backadopt.py) to offer. Nothing here touches the database, so
remote.py can use it.

It looks for cron lines and systemd units that run restic, resticprofile, autorestic, Borg, borgmatic or Kopia, borgmatic configs,
resticprofile profiles and Kopia connection files (root's, and the scan user's own).

**No secret leaves the host.** Hand-made backups keep passwords in cron lines, units, env files and configs, so BACKFIND redacts on the host,
before anything is printed, with one awk program (REDACT) that every line passes through:

- a cron, script, unit or env line is read as the shell reads it, word by word with its quotes. Every NAME=value whose name is not on a
  short safe list (SAFE_NAMES) is printed as NAME=<hidden>, and so is the value of every option whose name holds pass, secret, token, key,
  credential or auth (--password x, --password=x, --passphrase, --access-key, --secret-access-key, --key-id, --storage-key...). A quoted
  word that holds a command (sh -c '...') is read the same way, what echo and printf print and a here-string are hidden, and so is
  sshpass's -p and whatever a crontab line feeds the command after an unescaped %;
- a URL's password (https://user:pass@host) is hidden, its user too unless it is ssh:// or sftp://, and so is each value of an rclone
  connection string (:s3,access_key_id=...);
- a config prints only the named fields of its tool (repository, sources, keep_*, the storage type, bucket and path, ...), and for a key
  whose name says it holds a secret, only that it is set. Everything else in it is not printed.

Lines are tagged as SNAPFIND's are, so a line of a config can't pass for one of ours.
"""
from __future__ import annotations

import re
import shlex

from . import digits
from .snapfind import PAUSED, cron_calendar

TOOLS = ('restic', 'borg', 'kopia')
# names whose value is printed: places and switches, never a secret
SAFE_NAMES = ('RESTIC_REPOSITORY', 'RESTIC_PASSWORD_FILE', 'RESTIC_CACHE_DIR', 'RESTIC_HOST', 'BORG_REPO', 'BORG_BASE_DIR', 'BORG_CONFIG_DIR',
              'BORG_CACHE_DIR', 'BORG_KEYS_DIR', 'BORG_RELOCATED_REPO_ACCESS_IS_OK', 'BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK',
              'KOPIA_CONFIG_PATH', 'KOPIA_CACHE_DIRECTORY', 'KOPIA_LOG_DIR', 'HOME', 'PATH', 'SHELL', 'MAILTO', 'LANG', 'LC_ALL', 'TZ', 'USER',
              'LOGNAME', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'AWS_DEFAULT_REGION', 'AWS_REGION')
# the fields each config prints; any other key is left out, or printed as set when its name says it holds a secret
FIELDS = {
    'borgmatic': ('repositories', 'source_directories', 'path', 'label', 'exclude_patterns', 'keep_[a-z]+', 'archive_name_format', 'prefix',
                  'match_archives', 'compression', 'one_file_system', 'checks', 'name', 'frequency', 'check_last', 'only_run_on'),
    'resticprofile': ('profiles', 'repository', 'password-file', 'source', 'host', 'tag', 'keep-[a-z]+', 'schedule', 'inherit', 'initialize',
                      'compression', 'version', 'RESTIC_REPOSITORY', 'exclude', 'iexclude', 'exclude-file', 'exclude-caches',
                      'one-file-system', 'check', 'read-data', 'read-data-subset', 'option'),
    'autorestic': ('version', 'locations', 'backends', 'from', 'to', 'type', 'path', 'cron', 'options', 'forget', 'backup',
                   'keep-[a-z]+', 'exclude', 'one-file-system', 'rest', 's3', 'b2', 'azure', 'gs', 'sftp', 'rclone', 'local'),
    'kopia': ('type', 'bucket', 'prefix', 'endpoint', 'region', 'path', 'host', 'port', 'username', 'hostname', 'container', 'url', 'remotePath',
              'description'),
}

# POSIX awk: no gawk extensions, no regex intervals, no character classes (old mawk has none), and no single quote, since the program
# sits in single quotes in the script. m is the mode: cron (a crontab line), sh (a line of a script), unit (Key=value), env (a line of an
# environment file), or a config's tool (borgmatic, resticprofile, kopia).
REDACT = r"""
BEGIN { q1 = sprintf("%c", 39); skip = -1; cur = ""; sd = 0
  if (m == "borgmatic") white = "^(@@borgmatic@@)$"
  else if (m == "resticprofile") white = "^(@@resticprofile@@)$"
  else if (m == "autorestic") white = "^(@@autorestic@@)$"
  else if (m == "kopia") white = "^(@@kopia@@)$"
  safe = "^(@@safe@@)$" }
function secretname(n) { n = tolower(n); return n ~ /pass|secret|token|key|credential|auth|private|cookie/ }
function sshopt(n) { return n == "ssh_command" || n == "sshCommand" || n == "sshArguments" }
function url(w,   out, i, rest, at, j, auth, c, scheme, res) {
  out = ""
  while ((i = index(w, "://")) > 0) {
    scheme = substr(w, 1, i - 1); sub(/.*[^A-Za-z0-9+.-]/, "", scheme)
    out = out substr(w, 1, i + 2); rest = substr(w, i + 3); at = 0
    for (j = length(rest); j > 0; j--) if (substr(rest, j, 1) == "@") { at = j; break }
    if (!at) { w = rest; continue }
    auth = substr(rest, 1, at - 1); c = index(auth, ":")
    if (!c && (tolower(scheme) == "ssh" || tolower(scheme) == "sftp")) out = out auth "@"
    else if (c && (tolower(scheme) == "ssh" || tolower(scheme) == "sftp")) out = out substr(auth, 1, c) "<hidden>@"
    else out = out "<hidden>@"
    w = substr(rest, at + 1)
  }
  out = out w; res = ""
  while (match(out, /,[A-Za-z0-9_]+=/)) {
    res = res substr(out, 1, RSTART + RLENGTH - 1) "<hidden>"; out = substr(out, RSTART + RLENGTH)
    c = substr(out, 1, 1)
    if (c == "\"" || c == q1) { j = index(substr(out, 2), c); out = j ? substr(out, j + 2) : "" }
    j = index(out, ","); out = j ? substr(out, j) : ""
  }
  return res out
}
function word(w, u, depth,   eq, n, ln, r, hn, ha, sp) {
  if (w == "") return ""
  if (HN) { HN = 0; return "<hidden>" }
  if (HA) return "<hidden>"
  if (SP && u ~ /^-p/) { SP = 0; if (u == "-p") { HN = 1; return u } return "-p<hidden>" }
  if (u ~ /(^|\/)(echo|printf)$/) { HA = 1; return w }
  if (u ~ /(^|\/)sshpass$/) { SP = 1; return w }
  if (u ~ /^--?[A-Za-z]/) {
    eq = index(u, "="); n = eq ? substr(u, 1, eq - 1) : u; ln = tolower(n)
    if (ln ~ /pass|secret|token|key|credential|auth/ && ln !~ /^--?(password-file|repository-file)$/) {
      if (eq) return n "=<hidden>"
      if (ln !~ /^--?(no-|insecure|embed)/) HN = 1
      return n
    }
  } else if (u ~ /^[A-Za-z_][A-Za-z0-9_.-]*=/) {
    n = substr(u, 1, index(u, "=") - 1)
    if (n !~ safe) return n "=<hidden>"
  }
  if (u ~ /[ \t;|&<>()`]/) {
    if (depth >= 3) return "<hidden>"
    hn = HN; ha = HA; sp = SP; r = red(index(u, "://") ? url(u) : u, depth + 1); HN = hn; HA = ha; SP = sp
    return q1 r q1
  }
  return url(w)
}
function red(s, depth,   out, i, c, w, u, q, lt, n) {
  HN = 0; HA = 0; SP = 0; out = ""; w = ""; u = ""; q = ""; lt = 0; n = length(s)
  for (i = 1; i <= n; i++) {
    c = substr(s, i, 1)
    if (q == q1) { w = w c; if (c == q1) q = ""; else u = u c; continue }
    if (q == "\"") {
      w = w c
      if (c == "\\" && i < n) { i++; c = substr(s, i, 1); w = w c; u = u c; continue }
      if (c == "\"") q = ""; else u = u c
      continue
    }
    if (c == q1 || c == "\"") { q = c; w = w c; continue }
    if (c == "\\" && i < n) { i++; c = substr(s, i, 1); w = w "\\" c; u = u c; continue }
    if (c ~ /[ \t;|&<>()`]/) {
      out = out word(w, u, depth); w = ""; u = ""
      if (c == "<") { lt++; if (lt == 3) HN = 1 } else lt = 0
      if (c ~ /[;|&()`]/) { HA = 0; SP = 0 }
      out = out c; continue
    }
    lt = 0; w = w c; u = u c
  }
  return out word(w, u, depth)
}
function cronline(s,   i, c, n, p, k, j) {
  n = length(s)
  for (i = 1; i <= n; i++) {
    c = substr(s, i, 1)
    if (c == "\\" && substr(s, i + 1, 1) == "%") { i++; continue }
    if (c == "%") {
      p = substr(s, 1, i - 1); k = 0
      for (j = 1; j + 2 <= length(p); j++) if (substr(p, j, 3) == "://") k = j
      if (k && substr(p, k) !~ /[ \t@]/) p = substr(p, 1, k + 2) "<hidden>"
      return red(p, 0) "%<hidden>"
    }
  }
  return red(s, 0)
}
function value(v,   c, j, n, d) {
  sub(/^[ \t]+/, "", v); c = substr(v, 1, 1); n = length(v)
  if (c == "\"" || c == q1) {
    for (j = 2; j <= n; j++) { d = substr(v, j, 1); if (d == "\\" && c == "\"") j++; else if (d == c) { v = substr(v, 1, j); break } }
  } else sub(/[ \t]+#.*$/, "", v)
  sub(/[ \t]+$/, "", v); sub(/,$/, "", v)
  return v
}
function pop(ind, inclusive) { while (sd > 0 && (si[sd] > ind || (inclusive && si[sd] == ind))) sd--; cur = sd ? sk[sd] : "" }
function cfg(line,   ind, s, k, v, item) {
  sub(/\r$/, "", line)
  if (line ~ /^[ \t]*$/) return
  match(line, /^[ \t]*/); ind = RLENGTH
  if (skip >= 0) { if (ind > skip) return; skip = -1 }
  s = substr(line, ind + 1)
  if (s ~ /^(#|\/\/)/) return
  if (s ~ /^\[/) {
    sd = 0; cur = ""
    if (s ~ /^\[\[?[A-Za-z0-9_.@" -]+\]\]?[ \t]*(#.*)?$/) { sub(/[ \t]*#.*$/, "", s); gsub(/[][" ]/, "", s); print ind "\t[\t" s }
    return
  }
  item = 0
  if (s ~ /^-([ \t]|$)/) { item = 1; pop(ind, 0); s = substr(s, 2); sub(/^[ \t]+/, "", s); ind += 2 }
  if (match(s, /^"?[A-Za-z0-9_.-]+"?[ \t]*[:=]/)) {
    pop(ind, 1)
    k = substr(s, 1, RLENGTH - 1); v = value(substr(s, RLENGTH + 1))
    gsub(/"/, "", k); sub(/[ \t]+$/, "", k)
    if (v ~ /^[|>][-+0-9]*$/) { skip = ind; if (k !~ white && secretname(k)) print ind "\t" k "\tset"; else if (sshopt(k)) print ind "\t" k "\tssh-opt"; return }
    if (sshopt(k)) { if (v == "" || v == "{" || v == "[") skip = ind; print ind "\t" k "\tssh-opt"; return }
    if (v == "" || v == "{" || v == "[") { print ind "\t" k "\t" (v == "[" ? "[" : ""); sd++; si[sd] = ind; sk[sd] = k; cur = k; return }
    if (k ~ white) print ind "\t" k "\t" url(v)
    else if (secretname(k)) print ind "\t" k "\tset"
    return
  }
  if (!item && s ~ /^"/) pop(ind, 0)
  if (cur ~ white && (item || s ~ /^"/)) print ind "\t-\t" url(value(s))
}
{ if (length($0) > 8192) $0 = substr($0, 1, 8192)
  if (m == "cron") print cronline($0)
  else if (m == "sh" || m == "env") print red($0, 0)
  else if (m == "unit") { i = index($0, "="); print substr($0, 1, i) red(substr($0, i + 1), 0) }
  else cfg($0) }
"""
REDACT = (REDACT.replace('@@safe@@', '|'.join(SAFE_NAMES))
          .replace('@@borgmatic@@', '|'.join(FIELDS['borgmatic'])).replace('@@resticprofile@@', '|'.join(FIELDS['resticprofile']))
          .replace('@@autorestic@@', '|'.join(FIELDS['autorestic']))
          .replace('@@kopia@@', '|'.join(FIELDS['kopia'])))

# POSIX sh, no exit (it runs inside the inventory script). ROOT is empty on a host; the tests point it at a sandbox. Our own jobs are left
# out: units named sf-* (storageforge-job, restore tests) and any line that names storageforge.
BACKFIND = r"""(
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
ROOT=
HOMES="$ROOT/root"; [ -n "$HOME" ] && [ "$HOME" != /root ] && [ -z "$ROOT" ] && HOMES="$HOMES $HOME"
TOOLS='(^|[^A-Za-z0-9_.-])(restic|resticprofile|autorestic|borg|borgmatic|kopia)([^A-Za-z0-9_.-]|$)'
R='@@REDACT@@'
red() { awk -v m="$1" "$R"; }
tag() { t=$1; shift; while IFS= read -r l; do printf '%s' "$t"; for a in "$@"; do printf '\t%s' "$a"; done; printf '\t%s\n' "$l"; done; }
for f in "$ROOT"/etc/crontab "$ROOT"/etc/cron.d/*; do [ -f "$f" ] && [ -r "$f" ] || continue
  grep -sE "$TOOLS" "$f" | grep -v storageforge | red cron | tag C "$f" 1; done
for f in "$ROOT"/etc/cron.hourly/* "$ROOT"/etc/cron.daily/* "$ROOT"/etc/cron.weekly/* "$ROOT"/etc/cron.monthly/*; do [ -f "$f" ] && [ -r "$f" ] || continue
  x=0; [ -x "$f" ] && x=1; grep -sE "$TOOLS" "$f" | grep -v storageforge | red sh | tag C "$f" "$x"; done
me=$(id -un 2>/dev/null); mine=
for f in "$ROOT"/var/spool/cron/crontabs/* "$ROOT"/var/spool/cron/*; do [ -f "$f" ] && [ -r "$f" ] || continue
  u=${f##*/}; [ "$u" = "$me" ] && mine=1; grep -sE "$TOOLS" "$f" | grep -v storageforge | red cron | tag C "crontab:$u" 1; done
[ -n "$mine" ] || crontab -l 2>/dev/null | grep -E "$TOOLS" | grep -v storageforge | red cron | tag C "crontab:$me" 1
seen=' '
grep -lsE '^Exec(Start|StartPre|StartPost)=.*'"$TOOLS" "$ROOT"/etc/systemd/system/*.service "$ROOT"/usr/lib/systemd/system/*.service \
  "$ROOT"/lib/systemd/system/*.service | while IFS= read -r f; do
  u=${f##*/}; u=${u%.service}
  case "$u" in sf-*|storageforge*) continue ;; esac
  case "$seen" in *" $u "*) continue ;; esac
  grep -sE '^Exec(Start|StartPre|StartPost)=' "$f" | grep -v storageforge | grep -qE "$TOOLS" || continue
  seen="$seen$u "; t=
  for d in "$ROOT"/etc/systemd/system "$ROOT"/usr/lib/systemd/system "$ROOT"/lib/systemd/system; do [ -r "$d/$u.timer" ] && { t="$d/$u.timer"; break; }; done
  if [ -n "$t" ]; then cal=$(sed -n 's/^OnCalendar=//p' "$t" | head -n 1); on=$(systemctl is-enabled "$u.timer" 2>/dev/null)
  else cal=; on=$(systemctl is-enabled "$u.service" 2>/dev/null); fi
  printf 'U\t%s\t%s\t%s\t%s\t%s\n' "$u" "$f" "${t:+timer}" "$on" "$cal"
  grep -sE '^(ExecStart|ExecStartPre|ExecStartPost|Environment|EnvironmentFile|User)=' "$f" | red unit | tag V "$u"
  sed -n 's/^EnvironmentFile=-\{0,1\}//p' "$f" | while IFS= read -r e; do
    case "$e" in /*) ;; *) continue ;; esac
    [ -r "$ROOT$e" ] || { printf 'F\t%s\t%s\n' "$u" "$e"; continue; }
    grep -vE '^[ 	]*(#|$)' "$ROOT$e" | head -n 200 | red env | tag E "$u" "$e"
  done
done
conf() { tool=$1; shift; for c in "$@"; do [ -f "$c" ] || continue
  case "$c" in *.sf-bak|*.sf-takeover-*|*~|*.dpkg-*|*.rpmnew|*.rpmsave|*.orig|*.bak) continue ;; esac
  [ -r "$c" ] || { printf 'N\t%s\t%s\n' "$tool" "$c"; continue; }
  printf 'H\t%s\t%s\n' "$tool" "$c"; head -n 2000 "$c" | red "$tool" | tag K "$tool" "$c"
  [ "$tool" = kopia ] && [ -e "$c.kopia-password" ] && printf 'X\t%s\t%s\tpassword-file\n' "$tool" "$c"
done; }
conf borgmatic "$ROOT"/etc/borgmatic/config.yaml "$ROOT"/etc/borgmatic.d/*.yaml "$ROOT"/etc/borgmatic.d/*.yml
conf resticprofile "$ROOT"/etc/resticprofile/profiles.* "$ROOT"/usr/local/etc/resticprofile/profiles.* "$ROOT"/etc/xdg/resticprofile/profiles.*
conf autorestic "$ROOT"/etc/autorestic/.autorestic.yml "$ROOT"/etc/autorestic/.autorestic.yaml "$ROOT"/etc/autorestic.yml "$ROOT"/etc/autorestic.yaml
for h in $HOMES; do
  conf borgmatic "$h"/.config/borgmatic/config.yaml "$h"/.config/borgmatic.d/*.yaml "$h"/.config/borgmatic.d/*.yml
  conf resticprofile "$h"/.config/resticprofile/profiles.*
  conf autorestic "$h"/.autorestic.yml "$h"/.autorestic.yaml
  conf kopia "$h"/.config/kopia/*.config
done
) 2>/dev/null | head -n 5000""".replace('@@REDACT@@', REDACT)

_VIA = {'resticprofile': 'restic', 'autorestic': 'restic', 'restic': 'restic', 'borgmatic': 'borg', 'borg': 'borg', 'kopia': 'kopia'}
# options that take the next word, so it is not read as the command (resticprofile --name photos backup)
_VALUE_OPTIONS = {'-c', '--config', '-n', '--name', '-r', '--repo', '-o', '--option', '--config-file', '--password-file', '--verbosity',
                  '--log-dir', '--cache-dir', '--remote-path', '--rsh', '--lock-wait', '--log-file', '--password', '--passphrase',
                  '-l', '--location', '-e', '--exclude', '--iexclude', '--exclude-file', '--iexclude-file'}
_CMD_WORD = re.compile(r'[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)?(?:@[A-Za-z0-9_.-]+)?')
NICKNAMES = {'@hourly': 'hourly', '@daily': 'daily', '@midnight': 'daily', '@weekly': 'weekly', '@monthly': 'monthly', '@yearly': 'yearly',
             '@annually': 'yearly', '@reboot': None}


def _words(text: str) -> list[str]:
    try:
        return shlex.split(text, comments=False)
    except ValueError:
        return text.split()


def _options(words: list[str], *names: str) -> list[str]:
    """All non-hidden values of -x V, --name V or --name=V among words, in order."""
    out = []
    for i, w in enumerate(words):
        val = None
        for n in names:
            if w == n and i + 1 < len(words):
                val = words[i + 1]
                break
            if n.startswith('--') and w.startswith(n + '='):
                val = w[len(n) + 1:]
                break
            if not n.startswith('--') and len(n) == 2 and w.startswith(n) and len(w) > 2 and not w.startswith('--'):
                val = w[2:]
                break
        if val is not None and '<hidden>' not in val:
            out.append(val)
    return out


def _option(words: list[str], *names: str) -> str | None:
    """The value of the last -x V, --name V or --name=V among words, where a value that is hidden counts as none."""
    found = None
    for i, w in enumerate(words):
        for n in names:
            if w == n and i + 1 < len(words):
                found = words[i + 1]
            elif n.startswith('--') and w.startswith(n + '='):
                found = w[len(n) + 1:]
            elif not n.startswith('--') and len(n) == 2 and w.startswith(n) and len(w) > 2 and not w.startswith('--'):
                found = w[2:]
    return None if found is None or '<hidden>' in found else found


def command(text: str, depth: int = 0) -> dict | None:
    """What a cron line or ExecStart runs, from its redacted text: {program, tool, verb, config, profile, repository, env}, or None when no
    backup tool is run (a comment, a line that only mentions one). program is the word found (borgmatic, resticprofile, restic, ...), tool
    is restic, borg or kopia. The program is a word of its own (a path to it counts), and a quoted command (sh -c '...') is read too."""
    words = _words(text[:8192])
    i = next((n for n, w in enumerate(words) if '=' not in w and w.rsplit('/', 1)[-1] in _VIA), None)
    if i is None:
        if depth < 2:
            for w in words:
                if any(c in w for c in ' \t') and (inner := command(w, depth + 1)):
                    return inner
        return None
    program = words[i].rsplit('/', 1)[-1]
    head, words = words[:i], words[i + 1:]
    env = {}
    for w in head:
        name, eq, val = w.partition('=')
        if eq and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name):
            env[name] = 'set' if val == '<hidden>' else val
    args = [w for n, w in enumerate(words) if not w.startswith('-') and not (n and words[n - 1] in _VALUE_OPTIONS)]
    verb = next((w for w in args if _CMD_WORD.fullmatch(w)), None)
    out = {'program': program, 'tool': _VIA[program], 'verb': verb, 'config': None, 'profile': None, 'repository': None, 'env': env}
    if program in ('borgmatic', 'resticprofile', 'autorestic'):
        out['config'] = _option(words, '-c', '--config')
    if program == 'resticprofile':
        out['profile'] = _option(words, '-n', '--name')
        if verb and not out['profile']:
            if '.' in verb:
                out['profile'], _, out['verb'] = verb.partition('.')
            elif '@' in verb:
                out['verb'], _, out['profile'] = verb.partition('@')
            elif verb == 'run-schedule':
                sched = next((w for w in args[args.index(verb) + 1:] if '@' in w), '')
                out['verb'], _, out['profile'] = sched.partition('@')
    elif program == 'autorestic':
        locs = _options(words, '-l', '--location')
        all_locs = any(w in ('-a', '--all') for w in words)
        if locs:
            out['locations'] = locs
            if len(locs) == 1 and not all_locs:
                out['profile'] = locs[0]
        if all_locs:
            out['all_locations'] = True
    elif program == 'restic':
        out['repository'] = _option(words, '-r', '--repo') or _plain(env.get('RESTIC_REPOSITORY'))
        if ex := _options(words, '-e', '--exclude', '--iexclude'):
            out['excludes'] = ex
        if ef := _options(words, '--exclude-file', '--iexclude-file'):
            out['exclude_files'] = ef
        if any(w in ('--one-file-system', '-x') for w in words):
            out['one_fs'] = True
        if any(v.startswith('sftp.') for v in _options(words, '-o', '--option')):
            out['ssh_options_present'] = True
    elif program == 'borg':
        out['repository'] = next((w.split('::', 1)[0] for w in args if '::' in w), None) or _plain(env.get('BORG_REPO'))
        if ex := _options(words, '-e', '--exclude'):
            out['excludes'] = ex
        if ef := _options(words, '--exclude-file'):
            out['exclude_files'] = ef
        if any(w in ('--one-file-system', '-x') for w in words):
            out['one_fs'] = True
        if any(w == '--rsh' or w.startswith('--rsh=') for w in words) or ('BORG_' + 'RSH') in env:
            out['ssh_options_present'] = True
    elif program == 'kopia':
        out['config'] = _option(words, '--config-file') or _plain(env.get('KOPIA_CONFIG_PATH'))
    for k in ('config', 'repository', 'profile'):
        if not out[k] or '<hidden>' in out[k]:
            out[k] = None
    return out


def _plain(v: str | None) -> str | None:
    return None if v in (None, '', 'set') else v


def _cron(file: str, executable: str, line: str) -> dict | None:
    """One cron line or run-parts script line that runs a backup tool, as a schedule entry, or None."""
    paused = line.startswith(PAUSED)
    text = line[len(PAUSED):] if paused else line
    if text.lstrip().startswith('#'):
        return None
    cmd = command(text)
    if not cmd:
        return None
    entry = {'kind': 'cron', 'file': file, 'line': text, 'enabled': not paused, 'run': cmd}
    period = re.fullmatch(r'.*/etc/cron\.(hourly|daily|weekly|monthly)/.*', file)
    if period:      # a script run-parts starts: there is no time in it, and it is stopped by taking away its x bit
        entry.update(kind='script', enabled=executable == '1', calendar=period[1])
        return entry
    words = text.split()
    if words and words[0].startswith('@'):
        entry['calendar'] = NICKNAMES.get(words[0])
    else:
        entry['calendar'] = cron_calendar(words[:5])
    return entry


def _tree(lines: list[tuple[int, str, str]]) -> list[tuple[tuple, str, str]]:
    """A config's printed (indent, key, value) lines as (path, key, value): the path is the keys of the lines that opened a section around
    it, by indent, and a TOML [a.b] header opens a.b. A list item's key is '-'."""
    out, stack, section = [], [], ()
    for ind, key, val in lines:
        if key == '[':
            section, stack = tuple(p for p in val.split('.') if p), []
            continue
        while stack and stack[-1][0] >= ind:
            stack.pop()
        path = section + tuple(k for _, k in stack)
        out.append((path, key, val))
        if key != '-' and val in ('', '['):
            stack.append((ind, key))
    return out


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in '"\'':
        return v[1:-1]
    return v


def _list(v: str) -> list[str]:
    """A value that may be an inline list: ["/a", "/b"] or [/a, /b] or one value."""
    v = v.strip()
    if v.startswith('[') and v.endswith(']'):
        return [_unquote(x) for x in v[1:-1].split(',') if x.strip()]
    return [_unquote(v)] if v else []


def _number(v: str) -> int | None:
    return digits.read(_unquote(v), digits.COUNT)


def _truthy(v: str) -> bool:
    return _unquote(v).lower() in ('true', 'yes', '1', 'on')


def _map_check_freq(raw: str) -> tuple[str, str | None]:
    """Map a borgmatic/resticprofile check frequency to ('weekly'|'monthly', unmapped_note_or_None)."""
    s = raw.strip().lower()
    if s in ('weekly', '1 week', '7 days'):
        return 'weekly', None
    if s in ('monthly', '1 month', '30 days', '4 weeks'):
        return 'monthly', None
    if s in ('always', 'daily', '1 day', 'hourly'):
        return 'weekly', f'check frequency "{raw}"'
    return 'weekly', f'check frequency "{raw}"'


def _borgmatic(conf: str, lines: list) -> dict:
    j: dict = {'repositories': [], 'sources': [], 'keep': {}, 'secrets': [], 'excludes': [], 'one_fs': False, 'check_unmapped': []}
    checks: list[dict] = []
    check_last: str | None = None
    for path, key, val in _tree(lines):
        top = path[-1] if path else None
        if val == 'ssh-opt':
            j['ssh_options_present'] = True
        elif key == '-' and top == 'repositories' or key == 'path' and 'repositories' in path:
            j['repositories'].append(_unquote(val))
        elif key == 'repositories' and val not in ('', '['):
            j['repositories'] += _list(val)
        elif key == '-' and top == 'source_directories':
            j['sources'].append(_unquote(val))
        elif key == 'source_directories' and val not in ('', '['):
            j['sources'] += _list(val)
        elif key == '-' and top == 'exclude_patterns':
            j['excludes'].append(_unquote(val))
        elif key == 'one_file_system' and val not in ('', '['):
            j['one_fs'] = _truthy(val)
        elif 'checks' in path:
            if key == 'name' and val not in ('', '['):
                checks.append({'name': _unquote(val), 'frequency': None})
            elif key == 'frequency' and val not in ('', '[') and checks:
                checks[-1]['frequency'] = _unquote(val)
            elif key == '-' and val not in ('', '['):
                checks.append({'name': _unquote(val), 'frequency': None})
        elif key == 'checks' and val not in ('', '['):
            for c in _list(val):
                checks.append({'name': c, 'frequency': None})
        elif key == 'check_last' and val not in ('', '['):
            check_last = _unquote(val)
        elif key.startswith('keep_') and (n := _number(val)) is not None:
            j['keep'][key[5:]] = n
        elif val == 'set':
            j['secrets'].append(key)
        elif key in ('archive_name_format', 'prefix', 'match_archives', 'compression') and val:
            j[key] = _unquote(val)
    if checks:
        names = [c['name'].lower() for c in checks if c.get('name')]
        if 'disabled' in names:
            j['check'] = 'none'
            j['check_data'] = 0
        else:
            j['check_data'] = 100 if 'data' in names else 0
            freqs = [c['frequency'] for c in checks if c.get('frequency')]
            if freqs:
                data_freq = next((c['frequency'] for c in checks if c.get('name', '').lower() == 'data' and c.get('frequency')), None)
                mapped, note = _map_check_freq(data_freq or freqs[0])
                j['check'] = mapped
                if note:
                    j['check_unmapped'].append(note)
                for f in freqs:
                    if f != (data_freq or freqs[0]):
                        m2, n2 = _map_check_freq(f)
                        if n2 and n2 not in j['check_unmapped']:
                            j['check_unmapped'].append(n2)
                        elif m2 != mapped and f'check frequency "{f}"' not in j['check_unmapped']:
                            j['check_unmapped'].append(f'check frequency "{f}"')
            else:
                j['check'] = 'weekly'
            for nm in names:
                if nm not in ('repository', 'archives', 'data'):
                    j['check_unmapped'].append(f'check "{nm}"')
    if check_last is not None:
        j['check_unmapped'].append(f'check_last={check_last}')
    return j


_RP_SKIP = {'global', 'groups', 'includes', 'version'}


def _resticprofile(lines: list) -> dict[str, dict]:
    """resticprofile's profiles by name. Version 2 files hold them under profiles:, version 1 files at the top."""
    profiles: dict[str, dict] = {}
    for path, key, val in _tree(lines):
        if path[:1] == ('profiles',):
            path = path[1:]
        if not path or path[0] in _RP_SKIP:
            continue
        p = profiles.setdefault(path[0], {
            'repository': None, 'password_file': None, 'sources': [], 'keep': {}, 'keep_from': {},
            'own_schedule': {}, 'secrets': [], 'inherit': None, 'compression': None,
            'excludes': [], 'exclude_files': [], 'one_fs': None, 'check': None, 'check_data': None,
            'check_unmapped': [],
        })
        section = path[1] if len(path) > 1 else None
        top = path[-1]
        if key in ('repository', 'RESTIC_REPOSITORY') and val not in ('', '[', 'set'):
            p['repository'] = _unquote(val)
        elif key == 'password-file' and val not in ('', '['):
            p['password_file'] = _unquote(val)
        elif key == 'compression' and val not in ('', '['):
            p['compression'] = _unquote(val)
        elif key == 'source' and val not in ('', '['):
            p['sources'] += _list(val)
        elif key == '-' and top == 'source':
            p['sources'].append(_unquote(val))
        elif key in ('exclude', 'iexclude') and val not in ('', '['):
            p['excludes'] += _list(val)
        elif key == '-' and top in ('exclude', 'iexclude'):
            p['excludes'].append(_unquote(val))
        elif key in ('exclude-file', 'iexclude-file') and val not in ('', '['):
            p['exclude_files'] += _list(val)
        elif key == '-' and top in ('exclude-file', 'iexclude-file'):
            p['exclude_files'].append(_unquote(val))
        elif key == 'one-file-system' and val not in ('', '['):
            p['one_fs'] = _truthy(val)
        elif key == 'option' and val not in ('', '['):
            if any(x.startswith('sftp.') for x in _list(val)):
                p['ssh_options_present'] = True
        elif key == '-' and top == 'option':
            if _unquote(val).startswith('sftp.'):
                p['ssh_options_present'] = True
        elif section == 'check' and key == 'read-data' and val not in ('', '['):
            if _truthy(val):
                p['check_data'] = 100
                p['check'] = p['check'] or 'weekly'
        elif section == 'check' and key == 'read-data-subset' and val not in ('', '['):
            raw = _unquote(val)
            if raw.endswith('%'):
                n = digits.read(raw[:-1], digits.SMALL)
                if n is not None and 1 <= n <= 100:
                    p['check_data'] = n
                    p['check'] = p['check'] or 'weekly'
                else:
                    p['check_unmapped'].append(f'read-data-subset={raw}')
            else:
                p['check_unmapped'].append(f'read-data-subset={raw}')
        elif key.startswith('keep-') and key not in ('keep-tag', 'keep-within') and (n := _number(val)) is not None:
            p['keep'][key[5:]] = n
        elif key == 'schedule' and section and val not in ('', '['):
            scheds = _list(val)
            p['own_schedule'][section] = scheds      # resticprofile's own schedule words, which its generated units follow
            if section == 'check' and scheds:
                mapped, note = _map_check_freq(scheds[0])
                p['check'] = mapped
                if note:
                    p['check_unmapped'].append(note)
        elif key == 'inherit' and val:
            p['inherit'] = _unquote(val)
        elif val == 'set':
            p['secrets'].append(key)
    for name, p in profiles.items():
        seen, cur = {name}, p.get('inherit')
        while cur and cur in profiles and cur not in seen:
            seen.add(cur)
            parent = profiles[cur]
            if not p['repository'] and parent['repository']:
                p['repository'] = parent['repository']
            if not p['password_file'] and parent['password_file']:
                p['password_file'] = parent['password_file']
            if not p['compression'] and parent['compression']:
                p['compression'] = parent['compression']
            if not p['sources'] and parent['sources']:
                p['sources'] = list(parent['sources'])
            if not p['excludes'] and parent['excludes']:
                p['excludes'] = list(parent['excludes'])
            if not p['exclude_files'] and parent['exclude_files']:
                p['exclude_files'] = list(parent['exclude_files'])
            if p['one_fs'] is None and parent['one_fs'] is not None:
                p['one_fs'] = parent['one_fs']
            if p['check'] is None and parent['check'] is not None:
                p['check'] = parent['check']
            if p['check_data'] is None and parent['check_data'] is not None:
                p['check_data'] = parent['check_data']
            for u in parent['check_unmapped']:
                if u not in p['check_unmapped']:
                    p['check_unmapped'].append(u)
            if parent.get('ssh_options_present'):
                p['ssh_options_present'] = True
            for k, v in parent['keep'].items():
                if k not in p['keep']:
                    p['keep'][k] = v
                    p['keep_from'][k] = parent['keep_from'].get(k) or cur
            for k, v in parent['own_schedule'].items():
                p['own_schedule'].setdefault(k, list(v))
            for s in parent['secrets']:
                if s not in p['secrets']:
                    p['secrets'].append(s)
            cur = parent.get('inherit')
    for p in profiles.values():
        p['one_fs'] = bool(p['one_fs'])
    return profiles


def _autorestic(lines: list) -> dict[str, dict]:
    """autorestic's locations by name, resolving each location's `to` backends into restic repository specs."""
    backends: dict[str, dict] = {}
    locations: dict[str, dict] = {}
    for path, key, val in _tree(lines):
        if len(path) >= 2 and path[0] == 'backends':
            b = backends.setdefault(path[1], {'type': 'local', 'path': None, 'secrets': []})
            if val == 'set':
                b['secrets'].append(key)
            elif key == 'type' and val not in ('', '['):
                b['type'] = _unquote(val)
            elif key == 'path' and val not in ('', '['):
                b['path'] = _unquote(val)
            elif 'sftp.' in key or 'sftp.' in _unquote(val):
                b['ssh_options_present'] = True
        elif len(path) >= 2 and path[0] == 'locations':
            loc = locations.setdefault(path[1], {'sources': [], 'to': [], 'keep': {}, 'excludes': [], 'own_schedule': {}, 'secrets': [], 'one_fs': False})
            top = path[-1]
            if val == 'set':
                loc['secrets'].append(key)
            elif key == 'from' and val not in ('', '['):
                loc['sources'] += _list(val)
            elif key == '-' and top == 'from':
                loc['sources'].append(_unquote(val))
            elif key == 'to' and val not in ('', '['):
                loc['to'] += _list(val)
            elif key == '-' and top == 'to':
                loc['to'].append(_unquote(val))
            elif key == 'cron' and val not in ('', '['):
                loc['own_schedule']['backup'] = [_unquote(val)]
            elif key == 'exclude' and val not in ('', '['):
                loc['excludes'] += _list(val)
            elif key == '-' and top == 'exclude':
                loc['excludes'].append(_unquote(val))
            elif key == 'one-file-system' and val not in ('', '['):
                loc['one_fs'] = _truthy(val)
            elif key.startswith('keep-') and key not in ('keep-tag', 'keep-within') and (n := _number(val)) is not None:
                loc['keep'][key[5:]] = n
    out: dict[str, dict] = {}
    for name, loc in locations.items():
        repos = []
        secrets = list(loc['secrets'])
        ssh_opts = False
        for bname in loc['to']:
            b = backends.get(bname)
            if not b:
                continue
            if b.get('ssh_options_present'):
                ssh_opts = True
            for s in b['secrets']:
                if s not in secrets:
                    secrets.append(s)
            bpath, btype = b.get('path'), (b.get('type') or 'local').lower()
            if bpath:
                if btype == 'local' or bpath.startswith(f'{btype}:'):
                    repos.append(bpath)
                else:
                    repos.append(f'{btype}:{bpath}')
        out[name] = {
            'repositories': repos,
            'repository': repos[0] if repos else None,
            'sources': loc['sources'],
            'keep': loc['keep'],
            'excludes': loc['excludes'],
            'one_fs': loc['one_fs'],
            'own_schedule': loc['own_schedule'],
            'secrets': secrets,
            **({'ssh_options_present': True} if ssh_opts else {}),
        }
    return out


def _kopia(lines: list) -> dict:
    j = {'storage': {}, 'hostname': None, 'username': None, 'secrets': []}
    for path, key, val in _tree(lines):
        if val == 'ssh-opt':
            j['ssh_options_present'] = True
        elif val == 'set':
            j['secrets'].append(key)
        elif path[:1] == ('storage',) and key == 'type':
            j['storage']['type'] = _unquote(val)
        elif path[:2] == ('storage', 'config') and val not in ('', '['):
            j['storage'][key] = _unquote(val)
        elif not path and key in ('hostname', 'username'):
            j[key] = _unquote(val)
    return j


def parse(text: str) -> list[dict]:
    """BACKFIND's lines as the backups found: one dict per borgmatic config, resticprofile profile, Kopia connection file, and per repository
    that cron lines or units run restic, Borg or Kopia on by hand. Each has key (what tells it apart on its host), tool (restic, borg or
    kopia), via (borgmatic, resticprofile, kopia, cron, systemd), config, readable, name, schedule (the cron lines and timers that run it),
    and what its config says (repositories, sources, keep, secrets: the names of what is set, never a value)."""
    cron, units, unit_lines, env, confs, unreadable, pwfiles = [], {}, {}, {}, {}, [], set()
    for line in (text or '').splitlines():
        f = line.split('\t')
        tag = f[0]
        if tag == 'C' and len(f) >= 4:
            if e := _cron(f[1], f[2], '\t'.join(f[3:])):
                cron.append(e)
        elif tag == 'U' and len(f) == 6:
            units[f[1]] = {'unit': f[1], 'file': f[2], 'timer': f[3] == 'timer', 'enabled': f[4] == 'enabled', 'calendar': f[5] or None}
        elif tag == 'V' and len(f) >= 3 and '=' in f[2]:
            k, _, v = '\t'.join(f[2:]).partition('=')
            unit_lines.setdefault(f[1], []).append((k, v))
        elif tag == 'E' and len(f) >= 4:
            w = _words('\t'.join(f[3:]))
            w = w[1:] if w[:1] == ['export'] else w
            for x in w:
                name, eq, val = x.partition('=')
                if eq and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name):
                    env.setdefault(f[1], {})[name] = 'set' if val == '<hidden>' else val
        elif tag in ('H', 'N') and len(f) == 3 and f[1] in FIELDS:
            confs.setdefault((f[1], f[2]), [])
            if tag == 'N':
                unreadable.append((f[1], f[2]))
        elif tag == 'K' and len(f) >= 6 and f[1] in FIELDS and (ind := digits.read(f[3], digits.COUNT)) is not None:
            confs.setdefault((f[1], f[2]), []).append((ind, f[4], '\t'.join(f[5:])))
        elif tag == 'X' and len(f) == 4:
            pwfiles.add(f[2])
    found: dict[str, dict] = {}

    def entry(key, tool, via, config, **more):
        return found.setdefault(key, {'key': key, 'tool': tool, 'via': via, 'config': config, 'readable': True, 'name': config or key,
                                      'schedule': [], **more})
    for (program, conf), lines in confs.items():
        readable = (program, conf) not in unreadable
        if program == 'borgmatic':
            j = entry(f'borgmatic:{conf}', 'borg', 'borgmatic', conf, **(_borgmatic(conf, lines) if readable else {}))
            j['readable'] = readable
        elif program == 'kopia':
            j = entry(f'kopia:{conf}', 'kopia', 'kopia', conf, **(_kopia(lines) if readable else {}))
            j.update(readable=readable, password_saved=conf in pwfiles)
        elif program == 'autorestic':
            if not readable:
                entry(f'autorestic:{conf}', 'restic', 'autorestic', conf)['readable'] = False
            else:
                for name, p in _autorestic(lines).items():
                    entry(f'autorestic:{conf}#{name}', 'restic', 'autorestic', conf, profile=name, name=f'{conf} ({name})', **p)
        elif not readable:
            entry(f'resticprofile:{conf}', 'restic', 'resticprofile', conf)['readable'] = False
        else:
            for name, p in _resticprofile(lines).items():
                entry(f'resticprofile:{conf}#{name}', 'restic', 'resticprofile', conf, profile=name, name=f'{conf} ({name})', **p)
    runs = [(e, e['run']) for e in cron]
    for u, info in units.items():
        lines = unit_lines.get(u, [])
        execs = [v for k, v in lines if k == 'ExecStart'] or [v for k, v in lines if k.startswith('Exec')]
        unit_env = dict(env.get(u, {}))
        for k, v in lines:
            if k == 'Environment':
                for x in _words(v):
                    name, eq, val = x.partition('=')
                    if eq:
                        unit_env[name] = 'set' if val == '<hidden>' else val
        env_files = [v.lstrip('-') for k, v in lines if k == 'EnvironmentFile']
        for line in execs:
            cmd = command(line.lstrip('-@+!:'))
            if not cmd:
                continue
            cmd['env'] = {**unit_env, **cmd['env']}
            if cmd['tool'] == 'restic' and not cmd['repository'] and unit_env.get('RESTIC_REPOSITORY', 'set') != 'set':
                cmd['repository'] = unit_env['RESTIC_REPOSITORY']
            if cmd['tool'] == 'borg' and not cmd['repository'] and unit_env.get('BORG_REPO', 'set') != 'set':
                cmd['repository'] = unit_env['BORG_REPO']
            if cmd['tool'] == 'kopia' and not cmd['config'] and unit_env.get('KOPIA_CONFIG_PATH', 'set') != 'set':
                cmd['config'] = unit_env['KOPIA_CONFIG_PATH']
            runs.append(({'kind': 'timer' if info['timer'] else 'service', 'unit': u, 'file': info['file'], 'line': line, 'enabled': info['enabled'],
                          'calendar': info['calendar'], 'env_files': env_files, 'secrets': sorted(k for k, v in cmd['env'].items() if v == 'set')}, cmd))
            break
    for sched, cmd in runs:
        program, tool = cmd['program'], cmd['tool']
        targets = []
        if program == 'borgmatic':
            targets = [j for j in found.values() if j['via'] == 'borgmatic' and (cmd['config'] in (None, j['config']))]
        elif program == 'resticprofile':
            mine = [j for j in found.values() if j['via'] == 'resticprofile' and (cmd['config'] in (None, j['config']))]
            targets = [j for j in mine if j.get('profile') == (cmd['profile'] or 'default')] or [j for j in mine if not j['readable']]
        elif program == 'autorestic':
            mine = [j for j in found.values() if j['via'] == 'autorestic' and (cmd['config'] in (None, j['config']))]
            if cmd['verb'] == 'cron':
                targets = [j for j in mine if (j.get('own_schedule') or {}).get('backup')] or [j for j in mine if not j['readable']]
            elif cmd.get('all_locations'):
                targets = list(mine)
            elif cmd.get('locations'):
                wanted = set(cmd['locations'])
                targets = [j for j in mine if j.get('profile') in wanted] or [j for j in mine if not j['readable']]
            elif cmd['profile']:
                targets = [j for j in mine if j.get('profile') == cmd['profile']] or [j for j in mine if not j['readable']]
            else:
                targets = [j for j in mine if not j['readable']]
        elif program == 'kopia':
            mine = [j for j in found.values() if j['via'] == 'kopia']
            targets = [j for j in mine if j['config'] == cmd['config']] if cmd['config'] else (mine if len(mine) == 1 else [])
        if not targets:
            where = cmd['repository'] or cmd['config'] or sched.get('unit') or sched['file']
            via = 'systemd' if 'unit' in sched else 'cron'
            j = entry(f'{program}:{where}', tool, via if program in ('restic', 'borg', 'kopia') else program, cmd['config'],
                      repository=cmd['repository'], verbs=[], program=program)
            if program in ('borgmatic', 'resticprofile', 'kopia') and cmd['config'] is None:
                j['name'] = f'{program} on {where}'
            targets = [j]
        shared_keys = [t['key'] for t in targets] if len(targets) > 1 else []
        for j in targets:
            if cmd['verb'] and cmd['verb'] not in j.setdefault('verbs', []):
                j['verbs'].append(cmd['verb'])
            if cmd['verb'] == 'server':
                j['server'] = True
            for ex in cmd.get('excludes') or []:
                if ex not in j.setdefault('excludes', []):
                    j['excludes'].append(ex)
            for ef in cmd.get('exclude_files') or []:
                if ef not in j.setdefault('exclude_files', []):
                    j['exclude_files'].append(ef)
            if cmd.get('one_fs'):
                j['one_fs'] = True
            if cmd.get('ssh_options_present'):
                j['ssh_options_present'] = True
            entry_sched = dict(sched)
            if shared_keys:
                entry_sched['shared_with'] = [k for k in shared_keys if k != j['key']]
            j['schedule'].append(entry_sched)
    for j in found.values():
        j['verbs'] = j.get('verbs') or []
        for s in j['schedule']:
            s.pop('run', None)
    return sorted(found.values(), key=lambda j: j['key'])
