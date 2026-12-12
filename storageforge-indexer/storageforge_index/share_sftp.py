"""SFTP shares: OpenSSH's own internal-sftp on the server, chrooted to the share, and sshfs on the clients.

Server: sshd already runs on every host StorageForge reaches, so nothing is installed. Each share gets a chroot that sshd accepts
(root-owned and not writable by anyone else, which a data folder is not): /srv/storageforge-sftp/NAME, with the shared folder bound into
it at /srv/storageforge-sftp/NAME/NAME by a unit of StorageForge. A drop-in, /etc/ssh/sshd_config.d/50-storageforge-sftp.conf, puts the
accounts the share names in that chroot with internal-sftp only: no shell, no forwarding, no tunnels. sshd -t checks it before sshd is
reloaded; a config sshd rejects is taken back. Each client mount's public key goes into its account's authorized_keys with `restrict`.

Client: sshfs as a unit (storageforge-share-SERVER.<target>.service), with the mount's private key from the vault in a root-only file
and the server's host keys pinned from StorageForge's own scan, so a man in the middle is refused rather than learnt.
"""
from __future__ import annotations

import re

from . import names, netshares
from .netshares import Driver, Field
from .scriptkit import KEX_SSH_PATH

ACCOUNT = names.LOGIN
PUBKEY = re.compile(r'(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/=]{40,2000}( [^\x00-\x1f\x7f]{0,200})?')
UMASK = re.compile(r'0?[0-7]{3}')
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,40}')

BASH = r"""
KEX_SSH=@KEX_SSH@
SFTP_ROOT=${SF_SFTP_ROOT:-/srv/storageforge-sftp}
SFTP_CONF=${SF_SFTP_CONF:-/etc/ssh/sshd_config.d/50-storageforge-sftp.conf}
SFTP_STATE=${SF_SFTP_STATE:-$SFTP_ROOT/.sf-accounts}
sftp_bind_unit() { echo "storageforge-sftp-bind-$(systemd-escape -p "$1").service"; }   # the chroot path -> its bind unit
server_sftp() {
  local i idx=() body="# StorageForge SFTP shares for $(uname -n). Written by shares-$SERVER.sh; edit the design, not this file." keep=() chroot inner unit u users ro um changed=0
  mapfile -t idx < <(indices_of SFTP)
  if ((!${#idx[@]})); then
    if [[ -e $SFTP_CONF || -e $SFTP_STATE ]] || compgen -G "/etc/systemd/system/storageforge-sftp-bind-*" >/dev/null; then
      section "SFTP server"; drop_units storageforge-sftp-bind-
      sftp_sync_keys
      if [[ -e $SFTP_CONF ]] && ((APPLY)); then backup "$SFTP_CONF"; rm -f -- "$SFTP_CONF"; doing "removed $SFTP_CONF"; sshd_reload; elif [[ -e $SFTP_CONF ]]; then missing "would remove $SFTP_CONF"; fi
    fi
    return 0
  fi
  section "SFTP server (OpenSSH internal-sftp)"
  if ! grep -qsE "^\s*Include\s+/etc/ssh/sshd_config.d/\*\.conf" /etc/ssh/sshd_config; then
    conflict "/etc/ssh/sshd_config does not include /etc/ssh/sshd_config.d/*.conf: add that line at its top, then deploy again"; return 0
  fi
  for i in "${idx[@]}"; do
    changed=0; chroot=$SFTP_ROOT/${E_NAME[$i]}; inner=$chroot/${E_NAME[$i]}; unit=$(sftp_bind_unit "$inner"); keep+=("$unit")
    users=$(par users "${E_PARAM[$i]}"); ro=$(par readonly "${E_PARAM[$i]}"); um=$(par umask "${E_PARAM[$i]}")
    share_dir "${E_PATH[$i]}"
    if [[ -d $chroot ]] && [[ $(stat -c "%U %a" "$chroot") == "root 755" ]]; then ok "chroot $chroot"
    elif ((APPLY)); then mkdir -p -- "$inner" && chown root:root "$SFTP_ROOT" "$chroot" && chmod 755 "$SFTP_ROOT" "$chroot" && doing "chroot $chroot (root, 755)"
    else missing "chroot $chroot (root-owned, 755: sshd refuses any other)"; fi
    unit_file "$unit" "# Written by StorageForge: binds ${E_PATH[$i]} into the SFTP chroot of ${E_NAME[$i]}.
[Unit]
Description=StorageForge SFTP share ${E_NAME[$i]}: bind ${E_PATH[$i]}
RequiresMountsFor=${E_PATH[$i]}
Before=ssh.service sshd.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/usr/bin/mkdir -p \"$inner\"
ExecStart=/usr/bin/mount --bind \"${E_PATH[$i]}\" \"$inner\"
ExecStop=/usr/bin/umount -l \"$inner\"

[Install]
WantedBy=multi-user.target" && changed=1
    if ((APPLY)); then
      if ((changed)) && systemctl is-active -q "$unit"; then systemctl restart "$unit" || conflict "could not bind ${E_PATH[$i]} into $inner"; fi
      systemctl is-active -q "$unit" || systemctl enable --now "$unit" >/dev/null 2>&1 || conflict "could not bind ${E_PATH[$i]} into $inner: journalctl -u $unit"
    fi
    if timeout -k 2 10 mountpoint -q "$inner"; then ok "${E_PATH[$i]} is bound into $inner"; elif ((!APPLY)); then missing "${E_PATH[$i]} is not bound into $inner yet"; fi
    body+=$'\n\n'"Match User ${users// /,}"$'\n'"    ChrootDirectory $chroot"$'\n'"    ForceCommand internal-sftp -d /${E_NAME[$i]}${ro:+ -R}${um:+ -u $um}"
    body+=$'\n'"    AllowTcpForwarding no"$'\n'"    AllowAgentForwarding no"$'\n'"    X11Forwarding no"$'\n'"    PermitTunnel no"$'\n'"    PermitTTY no"
    for u in $users; do
      id -u "$u" >/dev/null 2>&1 && ok "account $u" || missing "account $u: make it first (useradd -M -s /usr/sbin/nologin $u), StorageForge does not make accounts"
    done
  done
  sftp_sync_keys
  MANAGED_FILES+=("$SFTP_CONF")
  if own_file "$SFTP_CONF" "$body"; then
    if sshd -t 2>/tmp/sf-sshd-t.$$; then sshd_reload; rm -f /tmp/sf-sshd-t.$$
    else conflict "sshd -t rejects the SFTP config, so it was taken back: $(head -n 2 /tmp/sf-sshd-t.$$ | tr "\n" " ")"; rm -f /tmp/sf-sshd-t.$$
      if [[ -e $SFTP_CONF.storageforge-$STAMP ]]; then cp -a -- "$SFTP_CONF.storageforge-$STAMP" "$SFTP_CONF"; else rm -f -- "$SFTP_CONF"; fi; fi
  fi
  drop_units storageforge-sftp-bind- "${keep[@]}"
}
sshd_reload() { systemctl reload "$(unit_of sshd ssh)" 2>/dev/null && doing "reloaded sshd" || conflict "could not reload sshd"; }
sftp_sync_keys() { # syncs tagged authorized_keys entries for all SFTP accounts (adding new ones, pruning removed ones)
  local j k u f home line cur_accts=() all_accts=() want=() bare=() out=() existing dup tmp new_body old_body untagged=0
  for j in "${!C_PROTO[@]}"; do [[ ${C_PROTO[$j]} == SFTP ]] || continue
    u=$(par user "${C_PARAM[$j]}"); k=$(par public_key "${C_PARAM[$j]}"); [[ -n $u && -n $k ]] || continue
    [[ " ${cur_accts[*]} " == *" $u "* ]] || cur_accts+=("$u")
    [[ " ${all_accts[*]} " == *" $u "* ]] || all_accts+=("$u")
  done
  if [[ -r $SFTP_STATE ]]; then
    while IFS= read -r u; do
      [[ -n $u && " ${all_accts[*]} " != *" $u "* ]] && all_accts+=("$u")
    done <"$SFTP_STATE"
  fi
  for u in ${all_accts[@]+"${all_accts[@]}"}; do
    home=$(getent passwd "$u" | cut -d: -f6); [[ -n $home ]] || continue
    f=$home/.ssh/authorized_keys
    want=(); bare=()
    for j in "${!C_PROTO[@]}"; do [[ ${C_PROTO[$j]} == SFTP ]] || continue
      [[ $(par user "${C_PARAM[$j]}") == "$u" ]] || continue
      k=$(par public_key "${C_PARAM[$j]}"); [[ -n $k ]] || continue
      line="restrict $k sf-sftp:$SERVER:${C_NAME[$j]}"
      dup=0
      for existing in ${want[@]+"${want[@]}"}; do [[ $existing == "$line" ]] && { dup=1; break; }; done
      ((dup)) || { want+=("$line"); bare+=("restrict $k"); }
    done
    out=(); untagged=0
    if [[ -r $f ]]; then
      while IFS= read -r existing || [[ -n $existing ]]; do
        if [[ $existing == *" sf-sftp:$SERVER:"* ]]; then continue; fi
        dup=0
        for line in ${bare[@]+"${bare[@]}"}; do [[ $existing == "$line" ]] && { dup=1; break; }; done
        ((dup)) && continue
        if ((!${#want[@]})) && [[ $existing == "restrict "* ]]; then untagged=1; fi
        out+=("$existing")
      done <"$f"
    fi
    for line in ${want[@]+"${want[@]}"}; do out+=("$line"); done
    new_body=; ((${#out[@]})) && new_body=$(printf "%s\n" "${out[@]}")
    old_body=; [[ -r $f ]] && old_body=$(cat "$f")
    if ((untagged)); then info "$f for $u has untagged restrict lines from before tagging: review them by hand"; fi
    if [[ ! -e $f && -z $new_body ]]; then continue; fi
    if [[ -r $f && $old_body == "$new_body" ]]; then ok "$u authorized_keys"
    elif ((APPLY)); then
      if install -d -m 700 -o "$u" -g "$(id -g "$u")" "$home/.ssh" 2>/dev/null || mkdir -p "$home/.ssh"; then
        tmp=$(umask 077; mktemp "$home/.ssh/.sf-ak.XXXXXX")
        if [[ -n $new_body ]]; then printf "%s\n" "$new_body" >"$tmp"; else : >"$tmp"; fi
        chmod 600 "$tmp"
        chown "$u:$(id -g "$u")" "$tmp" 2>/dev/null || true
        mv -f -- "$tmp" "$f" && doing "updated $f for $u" || { rm -f -- "$tmp"; conflict "could not write $f"; }
      else
        conflict "could not create $home/.ssh for $u"
      fi
    else
      missing "would update $f for $u"
    fi
  done
  if ((APPLY)); then
    if ((${#cur_accts[@]})); then
      mkdir -p "$(dirname "$SFTP_STATE")" && printf "%s\n" "${cur_accts[@]}" >"$SFTP_STATE"
    else
      rm -f -- "$SFTP_STATE"
    fi
  fi
}
client_sftp() {
  local i=$1 t=${C_TARGET[$1]} u key kh unit dir=${SF_SFTP_DIR:-/etc/storageforge/sftp} opts body kex mode floor
  u=$(par user "${C_PARAM[$i]}"); key=$(par key_secret "${C_PARAM[$i]}"); unit=$(share_unit "$t").service
  section "mount ${C_SOURCE[$i]} at $t (sshfs)"
  need_cmd sshfs "sshfs" sshfs fuse-sshfs sshfs sshfs || return 0
  # the key exchange the policy allows to the server, as StorageForge decided it for the server when it wrote this script (strict,
  # prefer, prefer@UNTIL; a script without it looks the address up in SF_KEX_PREFER), checked here with this host's OpenSSH
  mode=$(par kex "${C_PARAM[$i]}"); [[ -n $mode ]] || mode=$(sf_kex_for "$SERVER_ADDR")
  kex=$(sf_kex_opt "$mode") || { conflict "no post-quantum SSH key exchange to $SERVER_ADDR from here: the mount would be refused"; return 0; }
  floor=$(sf_kex_opt strict 2>/dev/null) || floor=$kex
  if ((APPLY)); then
    local src; src=$(secret "$key")
    [[ -n $src ]] || { conflict "the vault secret $key (the private key for $u) is not on this host: deploy from StorageForge, which brings it"; return 0; }
    sf_kex_ssh_install || { conflict "could not write $KEX_SSH"; return 0; }
    (umask 077; mkdir -p "$dir") && install -m 600 -- "$src" "$dir/$SERVER-$u.key"
    (umask 022; par known_hosts "${C_PARAM[$i]}" | tr "|" "\n" >"$dir/$SERVER.known_hosts")
    # The mount starts ssh through the wrapper, which works the key exchange out at each connection from the mode file (a prefer ends at
    # its until) and puts it first on the command line, where it wins. The post-quantum list is also in an ssh config file of the
    # mount's own (sshfs -F), the floor of anything that reads only the file: sshfs splits its -o options at commas, and the list has them
    (umask 022; printf "%s\n" "$mode" >"$dir/$SERVER-$u.kex")
    (umask 022; printf "# Written by StorageForge: the key exchange this mount may use (its policy; %s puts the list for the server first)\nKexAlgorithms %s\n" "$KEX_SSH" "${floor#-oKexAlgorithms=}" >"$dir/$SERVER-$u.ssh_config")
  fi
  opts="allow_other,reconnect,ServerAliveInterval=15,ServerAliveCountMax=3,IdentityFile=$dir/$SERVER-$u.key,UserKnownHostsFile=$dir/$SERVER.known_hosts,StrictHostKeyChecking=yes,Port=$(par port "${C_PARAM[$i]}")"
  [[ -z ${C_OPTS[$i]} ]] || opts+=,${C_OPTS[$i]}
  body="# Written by StorageForge: the SFTP share ${C_NAME[$i]} of $SERVER at $t.
[Unit]
Description=StorageForge SFTP share ${C_NAME[$i]} of $SERVER at $t
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStartPre=/usr/bin/mkdir -p \"$t\"
ExecStart=/usr/bin/sshfs -f -F $dir/$SERVER-$u.ssh_config -o $opts -o \"ssh_command=$KEX_SSH $dir/$SERVER-$u.kex\" $u@$SERVER_ADDR:/${C_NAME[$i]} \"$t\"
ExecStop=/bin/sh -c \"fusermount3 -uz \\\"$t\\\" 2>/dev/null || fusermount -uz \\\"$t\\\"\"
Restart=on-failure
RestartSec=15

[Install]
WantedBy=multi-user.target"
  local changed=0; unit_file "$unit" "$body" && changed=1
  if ((APPLY)); then
    if ((changed)) && systemctl is-active -q "$unit"; then systemctl restart "$unit" 2>/dev/null || true; fi
    systemctl is-active -q "$unit" || systemctl enable --now "$unit" >/dev/null 2>&1 || conflict "$unit did not start: journalctl -u $unit"
  fi
  if timeout -k 2 10 mountpoint -q "$t"; then ok "mounted"; elif ((APPLY)); then sleep 2; timeout -k 2 10 mountpoint -q "$t" && ok "mounted" || conflict "$t is not mounted: journalctl -u $unit"; else missing "not mounted"; fi
}
cleanup_sftp() {
  local i u f n dir=${SF_SFTP_DIR:-/etc/storageforge/sftp} keep_u=" " any=0
  [[ -d $dir ]] || return 0
  for i in "${!C_HOST[@]}"; do
    [[ ${C_HOST[$i]} == "$ME" && ${C_PROTO[$i]} == SFTP ]] || continue
    u=$(par user "${C_PARAM[$i]}")
    [[ -n $u ]] && keep_u+="$SERVER-$u "
    any=1
  done
  while IFS= read -r f; do
    [[ -n $f && -e $f ]] || continue
    n=$(basename "$f")
    n=${n%.ssh_config}; n=${n%.kex}; n=${n%.key}
    [[ $keep_u == *" $n "* ]] && continue
    if ((APPLY)); then rm -f -- "$f" && doing "removed $f" || conflict "could not remove $f"
    else missing "would remove $f"; fi
  done < <(find "$dir" -maxdepth 1 \( -name "$SERVER-*.key" -o -name "$SERVER-*.kex" -o -name "$SERVER-*.ssh_config" \) 2>/dev/null | sort)
  if ((!any)) && [[ -e "$dir/$SERVER.known_hosts" ]]; then
    if ((APPLY)); then rm -f -- "$dir/$SERVER.known_hosts" && doing "removed $dir/$SERVER.known_hosts" || conflict "could not remove $dir/$SERVER.known_hosts"
    else missing "would remove $dir/$SERVER.known_hosts"; fi
  fi
  return 0
}
""".replace('@KEX_SSH@', KEX_SSH_PATH)

# Mount options that would take the mount's ssh away from the policy or from its pinned host keys, compared without regard to case:
# sshfs passes an ssh option on as -oNAME=VALUE, which comes before the mount's own -F file and wins (KexAlgorithms in any form,
# + - ^ included); ssh_command and ssh_protocol replace the ssh that takes the policy; directport and passive (slave) leave ssh out
# altogether, with no encryption; the rest point ssh at another config, proxy, connection or host key file than StorageForge's.
REFUSED_OPTS = frozenset(('kexalgorithms', 'ssh_command', 'ssh_protocol', 'directport', 'passive', 'slave', 'proxycommand', 'proxyjump',
                          'stricthostkeychecking', 'userknownhostsfile', 'globalknownhostsfile', 'knownhostscommand', 'hostkeyalias',
                          'controlpath', 'controlmaster', 'controlpersist', 'include', 'identityfile', 'port', 'f', 'configfile'))


class Sftp(Driver):
    kex_clock = True        # the mount's wrapper ends a prefer at its until, by the client's clock

    @staticmethod
    def ssh_kex(e: dict) -> bool:
        """The client reaches the server over SSH: shares.script writes the key exchange decided for the server (kex)."""
        return True

    @staticmethod
    def check_options(opts: list) -> None:
        """Refuses a mount option that would undo the policy's key exchange or the pinned host keys (REFUSED_OPTS), or any that is a
        command-line flag (-F and the like)."""
        bad = [o for o in opts if o.startswith('-') or o.split('=', 1)[0].strip().lower() in REFUSED_OPTS]
        if bad:
            raise ValueError(f'{", ".join(bad)} cannot be set on an SFTP mount: the controller sets its ssh itself (the key exchange the '
                             'policy allows, the pinned host keys, the key and the port), and an option here would override it')

    def normalize(self, s: dict) -> dict:
        out = netshares.clean(self.fields, s)
        if out.get('umask') and not UMASK.fullmatch(out['umask']):
            raise ValueError('the umask is three octal digits, such as 002')
        return out

    def normalize_mount(self, s: dict) -> dict:
        out = netshares.clean(self.mount_fields, s)
        if out.get('user') and not ACCOUNT.fullmatch(out['user']):
            raise ValueError(f'{out["user"]!r} is not an account name')
        if out.get('public_key') and not PUBKEY.fullmatch(out['public_key']):
            raise ValueError('the public key is one OpenSSH public key line (ssh-ed25519 AAAA… comment)')
        return out

    @staticmethod
    def users(e: dict) -> list:
        return [u for u in (e.get('clients') or '').split() if u]

    def check(self, conn, hs, srv, e, say):
        if not NAME.fullmatch(e['name'] or ''):
            say('crit', 'an SFTP share needs a name of letters, digits, . _ - (it is the folder clients see)')
        users = self.users(e)
        bad = [u for u in users if not ACCOUNT.fullmatch(u)]
        if bad:
            say('crit', f'{", ".join(bad)} is not an account name: who may connect is a list of accounts on {srv["name"]}')
        if not users:
            say('crit', f'an SFTP share needs the accounts on {srv["name"]} that may use it')
        if 'root' in users:
            say('crit', 'root cannot be chrooted to a share: name the accounts that use it')
        say('note', f'{", ".join(users) or "the accounts"} are chrooted to {e["name"]} with internal-sftp only: no shell, no forwarding. '
                    'the controller does not make the accounts; each needs one on the server')
        st = e.get('settings') or {}
        if st.get('readonly'):
            say('note', 'read only: clients can list and download, not change anything')

    def check_mount(self, conn, srv, e, mt, ch, say):
        st = mt.get('settings') or {}
        if not st.get('user'):
            say('crit', f'{ch["name"]}:{mt["path"]}: name the account on {srv["name"]} it logs in as')
        elif st['user'] not in self.users(e):
            say('crit', f'{ch["name"]}:{mt["path"]}: {st["user"]} is not one of the accounts this share lets in')
        if not st.get('key_secret'):
            say('crit', f'{ch["name"]}:{mt["path"]}: name the vault secret with the private key it logs in with')
        if not st.get('public_key'):
            say('warn', f'{ch["name"]}:{mt["path"]}: no public key: its account on {srv["name"]} must already accept the key')
        if not srv.get('host_keys'):
            say('warn', f'The controller has no host key pinned for {srv["name"]}: rescan it, or the mount refuses to connect')

    def server_params(self, e, srv, hs):
        st = e.get('settings') or {}
        return {'users': ' '.join(self.users(e)), 'readonly': bool(st.get('readonly')), 'umask': st.get('umask') or ''}

    def client_params(self, e, mt, srv, hs):
        st = mt.get('settings') or {}
        keys = srv.get('host_keys') or []
        addr, port = srv['ssh_host'], int(srv.get('ssh_port') or 22)
        host = addr if port == 22 else f'[{addr}]:{port}'
        return {'user': st.get('user') or '', 'key_secret': st.get('key_secret') or '', 'public_key': st.get('public_key') or '',
                'port': port, 'known_hosts': '|'.join(f'{host} {k}' for k in keys if re.fullmatch(r'[a-z0-9@.-]+ [A-Za-z0-9+/=]+', k))}

    def client_source(self, e, address):
        return f'sftp://{address}/{e["name"]}'

    def client_secrets(self, e, mt):
        k = (mt.get('settings') or {}).get('key_secret')
        return [k] if k else []


netshares.register(Sftp(
    key='SFTP', label='SFTP',
    help='OpenSSH on the server, nothing to install: named accounts are chrooted to the share, and clients mount it with sshfs over a key from the vault.',
    clients_label='Accounts on the server that may connect', clients_help='Account names, space separated. Each needs an account on the server.',
    fields=[Field('readonly', 'bool', 'Read only', 'Clients can list and download, not change anything.', default=False),
            Field('umask', 'text', 'Umask for new files', 'Such as 002, so a group can share files.', placeholder='002')],
    mount_fields=[Field('user', 'text', 'Logs in as', 'One of the accounts the share lets in.', required=True, placeholder='backup'),
                  Field('key_secret', 'secret', 'Vault secret with its private key', 'An OpenSSH private key, kept in the vault.', required=True, placeholder='nas-sftp-key'),
                  Field('public_key', 'text', 'Its public key', 'Added to the account on the server, restricted to SFTP.', placeholder='ssh-ed25519 AAAA… backup@client')],
    needs_client='sshfs', bash=BASH))
