"""What takes root to read about a host's infrastructure: firewall rules, which process owns each listener, VMs, instances,
rootless containers and clients on storage ports. A signed run through storageforge-run, like the security measurement, and
only reads. Stored in security_measurements as kind 'infra'. Hosts with deploy access are read every 6 hours unless turned
off per host, and those without one, or where deploys are refused, stay at what a scan can see and say so.

Everything printed here lands in deploy_runs.output, so what could hold a secret never gets printed: no command lines, no
environment, no `incus list --format json` (its config can hold cloud-init data), only known Proxmox config keys.
"""
from __future__ import annotations

import json
import re
import shlex
import time

from . import alerts, deploy, digits, firewall, netfacts, readings, ringpath, security
from .db import Conn
from . import accessproxies, confread, overlays, tbadapters, tunnels, wlread
from .runtimes import docker, guests
from . import pvenode

MEASURE_EVERY = 6 * 3600
PATH_CAP = 262144                 # the path probe's state: ringpath.MAX_PEERS peers of the longest name and every number at its widest
OFF_KEY = 'infra.read.off'
SECTIONS = ('tools', 'fw_state', 'fwrules', 'path', 'lockdown', 'init', 'nft', 'iptables', 'ip6tables', 'ufw', 'firewalld', 'listeners', 'storage_clients', 'libvirt', 'libvirt_snap', 'libvirt_net', 'libvirt_pool',
            'incus', 'lxc', 'proxmox', 'proxmox_node', 'podman', 'wireguard', 'ip_forward', 'tailscale', 'netbird', 'headscale', 'tailscale_json', 'netbird_json', 'zt_info', 'zt_networks', 'zt_peers', 'headscale_json',
            'openvpn_status', 'openvpn_pki', 'nebula_conf', 'nebula_cert', 'netmaker_json', 'swan_sas', 'swan_conns', 'ziti_status', 'tp_status', 'tp_nodes', 'tp_conf',
            'tp_login', 'boundary_targets', 'boundary_conf', 'pomerium_conf', 'cloudflared', 'frp', 'ngrok', 'tunnel_procs', 'tunnel_cmdline', 'caddy', 'nginx', 'units', 'vm_mac', 'quadlet', 'wl_units', 'end')
PVE_KEYS = '^(cores|memory|onboot|unprivileged|net[0-9]+|(scsi|virtio|sata|ide|efidisk|tpmstate|mp)[0-9]+|rootfs): '
BODY = r"""
sec() { printf '\n@@%s\n' "$1"; }
try() { timeout 30 "$@" 2>/dev/null || :; }
has() { command -v "$1" >/dev/null; }
capped() { head -c "$1"; }                 # a section cut short fails to parse and reads as unreadable, not as smaller
one() { base64 | tr -d '\n'; }
sec tools; for c in nft iptables iptables-save ip6tables-save ufw firewall-cmd ss virsh incus lxc-ls qm pct pvesm podman wg tailscale netbird headscale zerotier-cli nebula netclient swanctl ziti-edge-tunnel tctl tsh boundary pomerium cloudflared frpc ngrok newt caddy nginx; do has "$c" && echo "$c"; done
sec fw_state; has firewall-cmd && try firewall-cmd --state
# which storageforge-fwrules is here (a v1 program has no version verb), its rollback units armed and not confirmed, the lines an
# undo could not run, and when the lockdown was taken off at a console
sec fwrules
fw=/usr/local/sbin/storageforge-fwrules
if [ -x "$fw" ]; then
  printf 'v\t%s\n' "$(try "$fw" version | head -n 1)"
  try "$fw" state | head -n 16
fi
# what the path probe (storageforge-path, ringpath.py) saw of each peer: its state file, which holds no secret
sec path
[ -r /var/lib/storageforge/sfnet-path.json ] && head -c @PATH_CAP@ /var/lib/storageforge/sfnet-path.json
# for the lockdown (lockdown.py): the interfaces (a tailnet's tailscale0 is exempted by name, never by its address range), the
# Proxmox cluster's peers from corosync's nodelist, and while the lockdown table is loaded, its log of the last 24 hours: who
# would have been cut off from an administration port (observe mode counts and logs, and drops nothing)
sec lockdown
# each interface with its link type (none: a tunnel with no link layer, as WireGuard and tun are), the default routes' interfaces,
# and each interface's addresses: an interface is exempted by name only when it is a tunnel apart from the LAN
if has ip; then
  try ip -o link show | awk '{ n = $2; sub(/:$/, "", n); sub(/@.*/, "", n); t = ""
    for (i = 3; i <= NF; i++) if ($i ~ /^link\//) { t = substr($i, 6); break }
    if (n != "") print "l\t" n "\t" t }' | head -n 200
  { ip -4 route show default 2>/dev/null; ip -6 route show default 2>/dev/null; } | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") print "r\t" $(i + 1) }' | head -n 16
  try ip -o addr show | awk '{ print "a\t" $2 "\t" $4 }' | head -n 400
fi
for f in /etc/pve/corosync.conf /etc/corosync/corosync.conf; do
  [ -r "$f" ] || continue
  awk '/^[ \t]*node[ \t]*\{/ { inn = 1; n = ""; a = "" } inn && /^[ \t]*name:/ { n = $2 } inn && /^[ \t]*ring0_addr:/ { a = $2 }
       inn && /^[ \t]*\}/ { if (a != "") printf "c\t%s\t%s\n", n, a; inn = 0 }' "$f" | head -n 64
  break
done
# the lifeline the host opened by itself (storageforge-lifeline), and the one it last closed: each a line of JSON it wrote
for f in open:/var/lib/storageforge/lockdown-lifeline.json last:/var/lib/storageforge/lockdown-lifeline.last.json; do
  [ -r "${f#*:}" ] && printf 'L\t%s\t%s\n' "${f%%:*}" "$(head -c 600 "${f#*:}" | tr -d '\n\t')"
done
if has nft && timeout 10 nft list table inet storageforge_lockdown >/dev/null 2>&1; then
  printf 't\tloaded\n'
  has journalctl && try journalctl -k -q --no-pager -o short-unix --since=-24h --grep='sf-lockdown ' | tail -n 400 | cut -c1-600 | sed 's/^/j\t/'
fi
# whether systemd runs the host, which the path probe's service needs
sec init; if [ -d /run/systemd/system ]; then echo systemd; else echo other; fi
sec nft
# table by table, and without iptables-nft's tables when iptables-save reads them better: with Docker and ufw those run to hundreds of KB as JSON
if has nft; then
  try nft -j list tables; echo
  ipt=; has iptables-save && [ -n "$(try iptables-save | grep -m1 '^-A')" ] && ipt=1
  try nft list tables | while read -r _ fam name; do
    case $ipt:$fam:$name in 1:ip:filter|1:ip:nat|1:ip:mangle|1:ip:raw|1:ip:security|1:ip6:filter|1:ip6:nat|1:ip6:mangle|1:ip6:raw|1:ip6:security) continue ;; esac
    try nft -j list table "$fam" "$name" | capped 60000; echo
  done
fi
sec iptables; has iptables-save && try iptables-save | capped 40000
sec ip6tables; has ip6tables-save && try ip6tables-save | capped 20000
sec ufw; has ufw && try ufw status verbose | capped 20000
sec firewalld; has firewall-cmd && try firewall-cmd --list-all-zones | capped 20000
sec listeners; has ss && try ss -H -tulnp | capped 40000
sec storage_clients; has ss && try ss -H -tn state established '( sport = :445 or sport = :139 or sport = :2049 )' | capped 20000
sec libvirt
if has virsh && try virsh -c qemu:///system version >/dev/null; then
  try virsh -c qemu:///system list --all --name | head -n 200 | while read -r d; do
    [ -n "$d" ] || continue
    st=$(try virsh -c qemu:///system domstate "$d" | head -n1)
    au=$(try virsh -c qemu:///system dominfo "$d" | sed -n 's/^Autostart: *//p')
    printf '%s\t%s\t%s\t%s\n' "$d" "$st" "$au" "$(try virsh -c qemu:///system dumpxml "$d" | one)"
  done
fi
# each VM's snapshots: what a snapshot's XML says before the copy of the domain it carries, and which is current
sec libvirt_snap
if has virsh && try virsh -c qemu:///system version >/dev/null; then
  try virsh -c qemu:///system list --all --name | head -n 200 | while read -r d; do
    [ -n "$d" ] || continue
    cur=$(try virsh -c qemu:///system snapshot-current --name "$d" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    try virsh -c qemu:///system snapshot-list "$d" --name | head -n 100 | while read -r n; do
      [ -n "$n" ] || continue
      printf '%s\t%s\t%s\t%s\n' "$d" "$n" "$([ "$n" = "$cur" ] && echo 1 || echo 0)" "$(try virsh -c qemu:///system snapshot-dumpxml "$d" "$n" | sed '/<domain[ >]/,$d' | capped 20000 | one)"
    done
  done
fi
sec libvirt_net
if has virsh; then try virsh -c qemu:///system net-list --all --name | head -n 50 | while read -r n; do [ -n "$n" ] && printf '%s\t%s\t%s\n' "$n" "$(try virsh -c qemu:///system net-dumpxml --inactive "$n" | one)" "$(try virsh -c qemu:///system net-info "$n" | one)"; done; fi
sec libvirt_pool
if has virsh; then try virsh -c qemu:///system pool-list --all --name | head -n 50 | while read -r n; do [ -n "$n" ] && printf '%s\t%s\t%s\n' "$n" "$(try virsh -c qemu:///system pool-dumpxml --inactive "$n" | one)" "$(try virsh -c qemu:///system pool-info --bytes "$n" | one)"; done; fi
sec incus
if has incus; then
  try incus list -f csv -c nstP4S | head -n 200 | while IFS= read -r l; do
    printf 'i\t%s\n' "$l"; n=${l%%,*}
    printf 'd\t%s\t%s\n' "$n" "$(try incus config device show "$n" | one)"
    for k in security.privileged security.nesting; do printf 's\t%s\t%s\t%s\n' "$n" "$k" "$(try incus config get "$n" "$k")"; done
  done
fi
sec lxc
if has lxc-ls; then
  try lxc-ls -f -F NAME,STATE,IPV4 | head -n 200 | while IFS= read -r l; do
    printf '%s\n' "$l"
    set -- $l
    n=$1
    case "$n" in ''|NAME|.*|*[!A-Za-z0-9._-]*) continue ;; esac
    [ -r "/var/lib/lxc/$n/config" ] || continue
    try awk -v name="$n" '/^[ \t]*lxc\.(mount\.entry|net\.[0-9]+\.(type|link|hwaddr)|idmap|apparmor\.profile|rootfs\.path)[ \t]*=/ { printf "c\t%s\t%s\n", name, $0 }' "/var/lib/lxc/$n/config" | head -n 100
  done
fi
sec proxmox
if has qm; then
  try qm list | awk 'NR>1 {print $1, $2, $3}' | head -n 200 | while read -r id name st; do
    printf 'g\tqemu\t%s\t%s\t%s\n' "$id" "$name" "$st"; try qm config "$id" | grep -E "$PVE_KEYS" | sed 's/^/c\t/'
  done
fi
if has pct; then
  try pct list | awk 'NR>1 {print $1, $2, $NF}' | head -n 200 | while read -r id st name; do
    printf 'g\tlxc\t%s\t%s\t%s\n' "$id" "$name" "$st"; try pct config "$id" | grep -E "$PVE_KEYS" | sed 's/^/c\t/'
  done
fi
sec proxmox_node
if has pvesm; then
  try pvesm status | awk 'NR>1 {printf "s\t%s\t%s\t%s\t%s\t%s\n", $1, $2, $3, $4, $5}' | head -n 100
  # the content types are in the storage configuration; asking pvesm for each is slow
  try awk '/^[a-z]+: / {n=$2} /^[ \t]+content / {printf "t\t%s\t%s\n", n, $2}' /etc/pve/storage.cfg | head -n 100 | while IFS="$(printf '\t')" read -r _ n c; do
    case ",$c," in *,iso,*) try pvesm list "$n" --content iso </dev/null | awk 'NR>1 {printf "i\t%s\t%s\n", $1, $4}' | head -n 200 ;; esac
    case ",$c," in *,vztmpl,*) try pvesm list "$n" --content vztmpl </dev/null | awk 'NR>1 {printf "v\t%s\t%s\n", $1, $4}' | head -n 200 ;; esac
    printf 't\t%s\t%s\n' "$n" "$c"
  done
  # only the storage location fields (never CIFS/PBS usernames, passwords or fingerprints)
  try awk '/^[a-z]+: / {n=$2} /^[ \t]+(path|pool|vgname|thinpool|datastore) / {printf "p\t%s\t%s\t%s\n", n, $1, $2}' /etc/pve/storage.cfg | head -n 200
fi
sec podman
if has podman && [ -d /var/lib/systemd/linger ]; then
  for u in /var/lib/systemd/linger/*; do
    u=${u##*/}; id -u "$u" >/dev/null 2>&1 || continue
    uid=$(id -u "$u"); ids=$(try runuser -u "$u" -- env XDG_RUNTIME_DIR="/run/user/$uid" podman ps -aq)
    [ -n "$ids" ] || continue
    printf 'u\t%s\n' "$u"
    # shellcheck disable=SC2086
    try runuser -u "$u" -- env XDG_RUNTIME_DIR="/run/user/$uid" podman container inspect --format "$FMT" $ids | capped 40000
  done
fi
sec wireguard
# public keys, endpoints and routes only. `wg show dump` and `wg showconf` print private keys, so neither is ever called
if has wg; then
  for i in $(try wg show interfaces); do
    printf 'i\t%s\t%s\t%s\n' "$i" "$(try wg show "$i" public-key)" "$(try wg show "$i" listen-port)"
    try wg show "$i" endpoints | sed "s/^/e\t$i\t/"
    try wg show "$i" allowed-ips | tr ' ' ',' | sed "s/\t/ /; s/ /\t/" | sed "s/^/a\t$i\t/"
    try wg show "$i" latest-handshakes | sed "s/^/h\t$i\t/"
    # per peer, whether a preshared key is set (1) or not (0). The key goes to awk and no further: only the digit is printed
    try wg show "$i" preshared-keys | awk -F '\t' -v i="$i" 'NF >= 2 { print "k\t" i "\t" $1 "\t" ($2 == "(none)" ? 0 : 1) }'
    # a key rotation under way on an interface StorageForge made: the public half of the key that waits. The file itself is never printed
    wgdir=${SF_WG_DIR:-/etc/wireguard}
    if [ -e "$wgdir/$i.storageforge" ] && [ -s "$wgdir/$i.key.next" ]; then printf 'n\t%s\t%s\n' "$i" "$(try wg pubkey <"$wgdir/$i.key.next")"; fi
  done
fi
sec ip_forward
# whether this host routes IPv4 between interfaces: a WireGuard hub needs it on (sfnetwork.py plans wg-forward only where it is not)
try cat /proc/sys/net/ipv4/ip_forward | head -n 1
sec tailscale; has tailscale && try tailscale status | head -n 200 | capped 12000
sec netbird; has netbird && try netbird status | head -n 40 | capped 4000
sec headscale; has headscale && try headscale nodes list | head -n 200 | capped 12000
# each private network's own account of itself, as JSON (overlays.py reads them)
sec tailscale_json; has tailscale && try tailscale status --json | capped 400000
sec netbird_json; has netbird && try netbird status --json | capped 400000
sec zt_info; has zerotier-cli && try zerotier-cli -j info | capped 4000
sec zt_networks; has zerotier-cli && try zerotier-cli -j listnetworks | capped 100000
sec zt_peers; has zerotier-cli && try zerotier-cli -j peers | capped 400000
sec headscale_json; has headscale && try headscale nodes list -o json | capped 400000
sec openvpn_status; for f in /run/openvpn-server/status-*.log /var/log/openvpn/openvpn-status.log /var/log/openvpn/status.log /etc/openvpn/openvpn-status.log; do [ -r "$f" ] && { capped 200000 < "$f"; break; }; done
# The certificates of an OpenVPN server, where its CA is kept beside it (easy-rsa): the index with the common name alone of each
# subject, when the CRL is next due, and when the certificates of the CA and of the server end. No key file is opened
sec openvpn_pki
for d in /etc/openvpn/easy-rsa/pki /etc/openvpn/server/easy-rsa/pki /etc/openvpn/pki /etc/easy-rsa/pki /usr/share/easy-rsa/pki /etc/openvpn/server /etc/openvpn; do
  [ -r "$d/index.txt" ] && { awk -F"\t" -v OFS="\t" "$PKI_AWK" "$d/index.txt" 2>/dev/null | head -n 2000 | capped 200000; break; }
done
if has openssl; then
  for f in /etc/openvpn/crl.pem /etc/openvpn/server/crl.pem /etc/openvpn/easy-rsa/pki/crl.pem /etc/openvpn/server/easy-rsa/pki/crl.pem /etc/openvpn/pki/crl.pem /etc/easy-rsa/pki/crl.pem; do
    [ -r "$f" ] || continue
    printf 'r\t%s\t%s\t%s\n' "$(try openssl crl -in "$f" -noout -lastupdate | cut -d= -f2-)" "$(try openssl crl -in "$f" -noout -nextupdate | cut -d= -f2-)" "$(try openssl crl -in "$f" -noout -text | grep -c 'Serial Number:')"
    break
  done
  for f in /etc/openvpn/server/*.crt /etc/openvpn/*.crt /etc/openvpn/easy-rsa/pki/ca.crt /etc/openvpn/server/easy-rsa/pki/ca.crt /etc/openvpn/pki/ca.crt /etc/easy-rsa/pki/ca.crt; do
    [ -r "$f" ] || continue
    printf 'c\t%s\t%s\t%s\n' "${f##*/}" "$(try openssl x509 -in "$f" -noout -enddate | cut -d= -f2-)" "$(try openssl x509 -in "$f" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= *//p' | head -n 1)"
  done | head -n 16
fi
# A configuration file that keeps credentials beside what is read (confread.py): a line that names one goes, with the block under
# it and any PEM block, before anything is printed. conf prints the first file that is there, confs each one
conf() { for f in "$@"; do [ -r "$f" ] && { awk -v re="$SCRUB_RE" "$SCRUB_AWK" "$f" 2>/dev/null | capped 60000; return 0; }; done; return 0; }
confs() { for f in "$@"; do [ -r "$f" ] && awk -v re="$SCRUB_RE" "$SCRUB_AWK" "$f" 2>/dev/null; done | capped 60000; return 0; }
# Nebula has no status command: its configuration, and the host certificate, which is public, as nebula-cert prints it
sec nebula_conf; conf /etc/nebula/config.yml /etc/nebula/config.yaml
sec nebula_cert
if has nebula-cert; then
  for f in /etc/nebula/config.yml /etc/nebula/config.yaml; do
    [ -r "$f" ] || continue
    c=$(awk '$1 == "cert:" { print $2; exit }' "$f" 2>/dev/null | tr -d '"')
    [ -r "${c:-/etc/nebula/host.crt}" ] && try nebula-cert print -json -path "${c:-/etc/nebula/host.crt}" | capped 20000
    break
  done
fi
sec netmaker_json; has netclient && try netclient list -l | capped 400000
# strongSwan: the tunnels and the connections, without the identity of either end, which can be a person
q=$(printf '\047')
sec swan_sas; has swanctl && try swanctl --list-sas | sed -E "s/^(  (local|remote) +)$q.*$q @ /\\1$q-$q @ /; s/ (EAP|XAuth): $q.*$q/ \\1: $q-$q/" | capped 400000
sec swan_conns; has swanctl && try swanctl --list-conns | grep -avE '^ +(id|ca_id|eap_id|xauth_id|aaa_id|groups|cert policy|certs|cacerts|ppk):' | capped 400000
# the access proxies (accessproxies.py). From Teleport only the fields that are read are printed: a label, a command or a user stays there
sec ziti_status; has ziti-edge-tunnel && try ziti-edge-tunnel tunnel_status | capped 400000
sec tp_status; has tctl && { try tctl status --format=json | grep -aoE '"(name|version)": *"[^"]*"' | head -n 2; try tctl status | grep -aE '^(Cluster|Version)' | head -n 2; }
sec tp_nodes; has tctl && try tctl get nodes --format=json | grep -aoE '"(kind|hostname|addr|use_tunnel)": *("[^"]*"|true|false)' | capped 400000
sec tp_conf; conf /etc/teleport.yaml /etc/teleport/teleport.yaml
sec tp_login; has tsh && try tsh status --format=json | grep -aoE '"(profile_url|cluster|valid_until)": *"[^"]*"' | head -n 3
# a target's description is free text and can name a person, and which credentials it is given is nobody else's business: both are emptied
sec boundary_targets; has boundary && try boundary targets list -recursive -scope-id global -format json </dev/null | sed -E 's/("description": *)"([^"\\]|\\.)*"/\1""/g; s/("[a-z_]*credential_source_ids": *)\[[^]]*\]/\1[]/g' | capped 400000
sec boundary_conf; confs /etc/boundary.d/controller.hcl /etc/boundary.d/worker.hcl /etc/boundary.d/boundary.hcl /etc/boundary/controller.hcl /etc/boundary/worker.hcl /etc/boundary/boundary.hcl
# a Pomerium policy names people: an address is replaced before the file is printed
sec pomerium_conf; conf /etc/pomerium/config.yaml /etc/pomerium/config.yml | sed -E 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+/someone/g'
# what a tunnel publishes (tunnels.py), without the lines that hold its credentials: a token never leaves the host
tunnel() { for f in "$@"; do [ -r "$f" ] && { awk -v re='@SECRET_LINE@' '@TUNNEL_AWK@' "$f" | capped 60000; return 0; }; done; return 0; }
sec cloudflared; tunnel /etc/cloudflared/config.yml /etc/cloudflared/config.yaml /root/.cloudflared/config.yml
sec frp; tunnel /etc/frp/frpc.toml /etc/frp/frpc.ini /etc/frpc.toml /etc/frpc.ini
sec ngrok; tunnel /etc/ngrok.yml /root/.config/ngrok/ngrok.yml /root/.ngrok2/ngrok.yml
sec tunnel_procs; for p in cloudflared frpc ngrok newt; do pgrep -x "$p" >/dev/null 2>&1 && echo "$p"; done
# a tunnel started with its token or secret as an argument: any account on the host can read that. Only the name is printed, never the line
sec tunnel_cmdline; for p in cloudflared newt; do pgrep -x "$p" -a 2>/dev/null | grep -qE -- '--(token|secret)[ =]' && echo "$p"; done
# site names and upstreams, no other line: these files can hold passwords and keys
sec caddy; for f in /etc/caddy/Caddyfile /etc/caddy/conf.d/*; do [ -r "$f" ] && grep -aE '^[^#[:space:]][^{]*\{[[:space:]]*$|^[[:space:]]*reverse_proxy[[:space:]]' "$f" | capped 12000; done
sec nginx; for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do [ -r "$f" ] && grep -aE '^[[:space:]]*(server_name|proxy_pass)[[:space:]]' "$f" | capped 12000; done
sec units; has systemctl && try systemctl list-units --type=service --state=running --no-legend --plain | awk '{print $1}' | grep -aE '^(authelia|authentik|keycloak|lldap|slapd|pomerium|traefik|caddy|nginx|wg-quick@|headscale|tailscaled|netbird)' | head -n 40
sec end
"""


def script(health: str = '') -> str:
    """health: the loopback health checks of the Toolbox tools on the host being read (tbadapters.health_body)."""
    fmt = docker.FMT_C[:-1] + ',' + docker.FMT_D_PODMAN[docker.FMT_D_PODMAN.index('"image_id"'):]
    return ('#!/usr/bin/env bash\n# Written by StorageForge. Only reads.\nset -u\nexport LC_ALL=C\nPATH=$PATH:/usr/sbin:/sbin\n'
            f'PVE_KEYS={shlex.quote(PVE_KEYS)}\nFMT={shlex.quote(fmt)}\n{SCRUB_VARS}' + BODY.replace('@TB_HEALTH@\n', health))


BODY = BODY.replace('@PATH_CAP@', str(PATH_CAP)).replace('@SECRET_LINE@', tunnels.SECRET_LINE).replace('@TUNNEL_AWK@', tunnels.TUNNEL_AWK).replace('\nsec end\n', '\n' + wlread.BODY + 'sec end\n')     # what workloads add (wlread.py)
BODY = BODY.replace('\nsec end\n', '\n' + tbadapters.BODY + '@TB_HEALTH@\nsec end\n')      # what the Toolbox adapters add (tbadapters.py)
SECTIONS = SECTIONS + tbadapters.SECTIONS
# The index of an OpenSSL CA, one certificate to a line: of the subject only the common name is printed, never an email address
PKI_AWK = '{ cn = $6; if (!sub(/.*\\/CN=/, "", cn)) cn = ""; sub(/\\/.*/, "", cn); print "i", $1, $2, $3, $4, cn }'
SCRUB_VARS = f'SCRUB_RE={shlex.quote(confread.SECRET_LINE)}\nSCRUB_AWK={shlex.quote(confread.SCRUB_AWK)}\nPKI_AWK={shlex.quote(PKI_AWK)}\n'


def _sections(text: str) -> dict:
    return netfacts.split_sections(text, SECTIONS, lines=True)


def parse_listeners(lines: list[str]) -> list[dict]:
    """ss -p: process names only. `users:(("sshd",pid=1,fd=3))` has no arguments in it."""
    out = []
    for line in lines:
        got = netfacts.parse_listeners(line)
        if got:
            names = sorted(set(re.findall(r'\("([^"]+)",pid=', line)))
            out.append({**got[0], 'process': names})
    return out


def parse_storage_clients(lines: list[str]) -> list[dict]:
    """`ss state established` drops its state column: recv send local peer. Counted per client and port, nothing more."""
    seen: dict = {}
    for line in lines:
        f = line.split()
        if len(f) < 4:
            continue
        local, peer = netfacts._split_addr(f[2]), netfacts._split_addr(f[3])
        if local and peer:
            key = (peer[0], local[1])
            seen[key] = seen.get(key, 0) + 1
    return [{'client': c, 'port': p, 'connections': n} for (c, p), n in sorted(seen.items())]


def _podman(lines: list[str]) -> list[dict]:
    out, user, buf = [], None, []

    def flush():
        if user is None or not buf:
            return
        text = '@@engine\tpodman\trootless\n@@containers\n' + '\n'.join(buf) + '\n@@details\n' + '\n'.join(buf)
        try:
            out.append({'user': user, 'containers': docker.parse_engine(text)['containers']})
        except Exception:                                  # noqa: BLE001  JSON of a shape the reader does not expect: one user never costs the scan
            out.append({'user': user, 'containers': [], 'error': 'could not be read'})

    for line in lines:
        if line.startswith('u\t'):
            flush()
            user, buf = line[2:], []
        else:
            buf.append(line)
    flush()
    return out


WGKEY = re.compile(r'[A-Za-z0-9+/]{42,43}=')
# ASCII digits, bounded (digits.py says why): a port or a time beyond them is read as none, never raised (sfcontroller reads its
# link's report with the same two)
STAMP, PORT = digits.TIME, digits.PORT


def parse_wireguard(lines: list[str]) -> list[dict]:
    """One record per interface, keyed on public keys. A line that holds anything else is dropped: nothing here may hold a secret."""
    ifaces: dict = {}
    for line in lines:
        f = line.split('\t')
        if f[0] == 'i' and len(f) >= 4 and WGKEY.fullmatch(f[2]):
            ifaces[f[1]] = {'name': f[1], 'public_key': f[2], 'listen_port': int(f[3]) if PORT.fullmatch(f[3]) else None, 'peers': {}}
        elif f[0] == 'n' and len(f) >= 3 and f[1] in ifaces and WGKEY.fullmatch(f[2]):
            ifaces[f[1]]['next_public_key'] = f[2]          # the key a rotation will switch to
        elif f[0] in ('e', 'a', 'h', 'k') and len(f) >= 4 and f[1] in ifaces and WGKEY.fullmatch(f[2]):
            peer = ifaces[f[1]]['peers'].setdefault(f[2], {'public_key': f[2], 'endpoint': None, 'allowed_ips': [], 'handshake': None})
            if f[0] == 'k':
                if f[3] in ('0', '1'):                       # set or not set, never the key: anything else is dropped
                    peer['psk'] = f[3] == '1'
            elif f[0] == 'e':
                peer['endpoint'] = None if f[3] == '(none)' else f[3]
            elif f[0] == 'a':
                peer['allowed_ips'] = [x for x in f[3].replace(' ', ',').split(',') if x and x != '(none)']
            else:
                peer['handshake'] = int(f[3]) if STAMP.fullmatch(f[3]) and int(f[3]) else None
    return [{**i, 'peers': list(i['peers'].values())} for i in ifaces.values()]


def parse_tailscale(lines: list[str]) -> list[dict]:
    """`tailscale status`: address, name, user, OS, state. The user is left out."""
    out = []
    for line in lines:
        f = line.split()
        if len(f) >= 4 and re.fullmatch(r'[0-9.:a-f]+', f[0]) and '.' in f[0] or (len(f) >= 4 and ':' in f[0]):
            out.append({'ip': f[0], 'name': f[1], 'os': f[3], 'active': 'active' in line})
    return out


def parse_proxy_routes(caddy: list[str], nginx: list[str]) -> list[dict]:
    routes, site = [], None
    for line in caddy:
        text = line.strip()
        if text.endswith('{') and not line[:1].isspace():
            site = text[:-1].strip()
        elif text.startswith('reverse_proxy') and site:
            for up in text.split()[1:]:
                if not up.startswith(('{', '@')):
                    routes.append({'proxy': 'caddy', 'site': site, 'upstream': up})
    names = None
    for line in nginx:
        text = line.strip().rstrip(';')
        if text.startswith('server_name'):
            names = ' '.join(text.split()[1:]) or None
        elif text.startswith('proxy_pass') and names:
            routes.append({'proxy': 'nginx', 'site': names, 'upstream': text.split()[1] if len(text.split()) > 1 else ''})
    return routes[:200]


def parse_overlays(s: dict) -> list[dict]:
    """Every private network the host could describe (overlays.py), one reading each. A tool that printed nothing is left out,
    and a reader that fails on what it was given leaves an error in its place: one tool never costs the scan the others."""
    def text(name):
        return '\n'.join(s.get(name, [])).strip()
    out = []

    def read(network, reader, *sections):
        if not text(sections[0]) and not (network == 'ipsec' and text(sections[-1])):
            return
        try:
            out.append(reader(*(text(x) for x in sections)))
        except Exception:                                  # noqa: BLE001  the readers are written not to raise; this is for the day one does
            out.append({'network': network, 'error': 'could not be read'})
    for section, network, reader in (('tailscale_json', 'tailscale', overlays.tailscale), ('netbird_json', 'netbird', overlays.netbird), ('headscale_json', 'tailscale', overlays.headscale),
                                     ('openvpn_status', 'openvpn', overlays.openvpn), ('netmaker_json', 'netmaker', overlays.netmaker)):
        read(network, reader, section)
    read('zerotier', overlays.zerotier, 'zt_info', 'zt_networks', 'zt_peers')
    read('nebula', overlays.nebula, 'nebula_conf', 'nebula_cert')
    read('ipsec', overlays.strongswan, 'swan_sas', 'swan_conns')
    if text('openvpn_pki'):
        # the certificates belong to the server the status file is of; a server with no status file is still a server
        server = next((o for o in out if o.get('network') == 'openvpn' and not o.get('error')), None)
        if server is None:
            server = {'network': 'openvpn', 'state': 'server', 'self': None, 'peers': [], 'routes': [], 'control': None, 'status_read': False}
            out.append(server)
        try:
            server['pki'] = overlays.openvpn_certificates(text('openvpn_pki'))
        except Exception:                                  # noqa: BLE001
            server['pki'] = {'network': 'openvpn', 'error': 'could not be read'}
    return out


def parse_proxies(s: dict) -> list[dict]:
    """What each access proxy on the host gives access to (accessproxies.py), one reading each."""
    def text(name):
        return '\n'.join(s.get(name, [])).strip()
    out = []
    for tool, sections in (('openziti', ('ziti_status',)), ('teleport', ('tp_status', 'tp_nodes', 'tp_conf', 'tp_login')), ('boundary', ('boundary_targets', 'boundary_conf')),
                           ('pomerium', ('pomerium_conf',))):
        if not any(text(x) for x in sections):
            continue
        try:
            out.append(accessproxies.READERS[tool](*(text(x) for x in sections)))
        except Exception:                                  # noqa: BLE001
            out.append({'tool': tool, 'error': 'could not be read'})
    return out


def parse_tunnels(s: dict) -> list[dict]:
    """What each tunnel on the host publishes (tunnels.py). A tunnel that runs with nothing to read here is still listed: it
    publishes something, and where is kept at its server."""
    running = {{'frpc': 'frp'}.get(p.strip(), p.strip()) for p in s.get('tunnel_procs', []) if p.strip()}
    out = []
    for tool, read in tunnels.READERS.items():
        text = '\n'.join(s.get(tool, [])).strip()
        if text:
            try:
                out.append(read(text) | {'running': tool in running})
            except Exception:                              # noqa: BLE001
                out.append({'tool': tool, 'error': 'could not be read', 'running': tool in running})
        elif tool in running:
            out.append({'tool': tool, 'server': None, 'published': [], 'remote': True, 'running': True})
    if 'newt' in running:
        out.append({'tool': 'newt', 'server': 'its Pangolin server', 'published': [], 'remote': True, 'running': True})
    exposed = {p.strip() for p in s.get('tunnel_cmdline', [])}
    return [t | {'token_on_command_line': True} if t.get('tool') in exposed else t for t in out]


def parse_fwrules(lines: list[str]) -> dict | None:
    """{'version', 'pending': {unit: deadline}, 'failed': {unit: lines an undo could not run}, 'local_off': when the lockdown was
    taken off at a console, or None} of the host's storageforge-fwrules; None when it has none. A program that does not know
    `version` is v1, from before the named rollback units."""
    version, pending, failed, off = None, {}, {}, None
    for line in lines:
        parts = line.rstrip('\n').split('\t')
        if parts[0] == 'v' and len(parts) == 2:
            version = int(parts[1]) if re.fullmatch(r'[1-9][0-9]{0,2}', parts[1]) else 1
        elif parts[0] in ('p', 'f') and len(parts) == 3 and re.fullmatch(r'sf-[a-z]+-rollback', parts[1]) and re.fullmatch(r'[0-9]{1,12}', parts[2]):
            (pending if parts[0] == 'p' else failed)[parts[1]] = int(parts[2])
        elif parts[0] == 'o' and len(parts) == 2 and re.fullmatch(r'[0-9]{1,12}', parts[1]):
            off = int(parts[1])
    if version is None:
        return None
    return {'version': version, 'pending': pending, 'failed': failed, 'local_off': off}


def parse_path(lines: list[str]) -> dict | None:
    """The path probe's state (ringpath.parse_state): what it saw of each peer it probes. None when there is none; {'unreadable': True}
    when there is one and it does not parse, so a probe that runs is not taken for one that does not."""
    text = '\n'.join(lines).strip()
    if not text:
        return None
    return ringpath.parse_state(text) or {'unreadable': True}


def parse_lockdown(lines: list[str]) -> dict:
    """The lockdown section: {'interfaces', 'kinds': {interface: its link type, none for a tunnel}, 'default': the default routes'
    interfaces, 'addresses': {interface: [address/prefix]}, 'cluster': [{'name', 'address'}], 'loaded': the lockdown table is there,
    'log': the lines of its log (lockdown.parse_log reads each)}. Anything out of shape is left out."""
    ifaces, cluster, log, loaded = [], [], [], False
    lifeline: dict = {'open': None, 'last': None}
    kinds: dict = {}
    default: list = []
    addresses: dict = {}
    name = re.compile(r'[A-Za-z0-9_.:-]{1,15}')
    for line in lines:
        parts = line.rstrip('\n').split('\t', 2)
        if parts[0] == 'l' and len(parts) in (2, 3) and name.fullmatch(parts[1]) and parts[1] not in ifaces:
            ifaces.append(parts[1])
            if len(parts) == 3 and re.fullmatch(r'[a-z0-9_]{1,24}', parts[2]):
                kinds[parts[1]] = parts[2]
        elif parts[0] == 'r' and len(parts) == 2 and name.fullmatch(parts[1]) and parts[1] not in default:
            default.append(parts[1])
        elif parts[0] == 'a' and len(parts) == 3 and name.fullmatch(parts[1]) and re.fullmatch(r'[0-9A-Fa-f:.]{2,45}/\d{1,3}', parts[2]):
            addresses.setdefault(parts[1], [])
            if len(addresses[parts[1]]) < 32:
                addresses[parts[1]].append(parts[2])
        elif parts[0] == 'c' and len(parts) == 3 and re.fullmatch(r'[0-9A-Za-z.:-]{1,253}', parts[2]) and len(cluster) < 64:
            cluster.append({'name': parts[1][:63] if re.fullmatch(r'[A-Za-z0-9._-]{0,63}', parts[1]) else '', 'address': parts[2]})
        elif parts[0] == 't' and len(parts) == 2 and parts[1] == 'loaded':
            loaded = True
        elif parts[0] == 'L' and len(parts) == 3 and parts[1] in ('open', 'last'):
            lifeline[parts[1]] = _lifeline(parts[2])
        elif parts[0] == 'j' and len(parts) >= 2 and len(log) < 400:
            log.append('\t'.join(parts[1:])[:600])
    return {'interfaces': ifaces[:200], 'kinds': kinds, 'default': default[:16], 'addresses': addresses, 'cluster': cluster, 'loaded': loaded, 'log': log,
            'lifeline': lifeline}


def _lifeline(text: str) -> dict | None:
    """One lifeline file as storageforge-lifeline writes it: {'opened_at', 'reason', 'fresh_since', 'closed_at'}, or None when it is
    out of shape. An open file that cannot be read still says the lifeline is open: {'opened_at': None, 'reason': 'unreadable'}."""
    try:
        d = json.loads(text)
    except ValueError:
        return {'opened_at': None, 'reason': 'unreadable', 'fresh_since': None, 'closed_at': None}
    if not isinstance(d, dict):
        return {'opened_at': None, 'reason': 'unreadable', 'fresh_since': None, 'closed_at': None}
    num = lambda v: v if type(v) is int and 0 <= v < 1 << 40 else None     # noqa: E731
    reason = d.get('reason') if isinstance(d.get('reason'), str) and re.fullmatch(r'[a-z-]{1,40}', d['reason']) else 'unknown'
    return {'opened_at': num(d.get('opened_at')), 'reason': reason, 'fresh_since': num(d.get('fresh_since')), 'closed_at': num(d.get('closed_at'))}


def parse_init(lines: list[str]) -> str | None:
    """'systemd' or 'other' as the reading found the host; None from a reading before the section."""
    got = ''.join(lines).strip()
    return got if got in ('systemd', 'other') else None


def fwrules_version(reading: dict | None) -> int | None:
    """The storageforge-fwrules version a reading found on the host (1 for one before named rollback units), None when none."""
    return ((reading or {}).get('fwrules') or {}).get('version')


def parse_access(s: dict, tools: list[str]) -> dict:
    read = parse_overlays(s)
    # the JSON says more than the text and is not cut at 200 lines; the text is what an older tailscale still gives
    ts = next((o for o in read if o['network'] == 'tailscale' and o.get('self') and not o.get('error')), None)
    tailscale = ([{'ip': p['addresses'][0], 'name': p['name'] or p['addresses'][0], 'os': p['os'], 'active': bool(p['online'])} for p in ts['peers'] if p['addresses']]
                 if ts else parse_tailscale(s.get('tailscale', [])) if 'tailscale' in tools else None)
    fwd = ''.join(s.get('ip_forward', [])).strip()
    return {'wireguard': parse_wireguard(s.get('wireguard', [])) if 'wg' in tools else None, 'ip_forward': int(fwd) if fwd in ('0', '1') else None, 'tailscale': tailscale, 'overlays': read, 'proxies': parse_proxies(s), 'tunnels': parse_tunnels(s),
            'netbird': 'netbird' in tools, 'headscale': 'headscale' in tools, 'proxy_routes': parse_proxy_routes(s.get('caddy', []), s.get('nginx', [])),
            'units': [u.strip() for u in s.get('units', []) if u.strip()]}


def parse(text: str) -> dict | None:
    """None unless the script ran to its end."""
    s = _sections(text)
    if 'end' not in s:
        return None
    tools = [t.strip() for t in s.get('tools', []) if t.strip()]
    joined = {k: '\n'.join(v).strip() for k, v in s.items()}
    fw = firewall.model({'tools': tools, 'nft': joined.get('nft'), 'iptables': joined.get('iptables'), 'ip6tables': joined.get('ip6tables'),
                         'ufw': joined.get('ufw'), 'firewalld': joined.get('firewalld'), 'firewalld_state': joined.get('fw_state')})
    return {'tools': tools, 'firewall': fw, 'fwrules': parse_fwrules(s.get('fwrules', [])), 'path': parse_path(s.get('path', [])), 'lockdown': parse_lockdown(s.get('lockdown', [])), 'init': parse_init(s.get('init', [])), 'listeners': parse_listeners(s.get('listeners', [])), 'storage_clients': parse_storage_clients(s.get('storage_clients', [])),
            'libvirt': guests.with_snapshots(guests.parse_libvirt(s.get('libvirt', [])), guests.parse_libvirt_snapshots(s.get('libvirt_snap', []))), 'libvirt_networks': guests.parse_libvirt_networks(s.get('libvirt_net', [])),
            'libvirt_pools': guests.parse_libvirt_pools(s.get('libvirt_pool', [])), 'incus': guests.parse_incus(s.get('incus', [])), 'lxc': guests.parse_lxc(s.get('lxc', [])),
            'proxmox': guests.parse_proxmox(s.get('proxmox', [])),
            'proxmox_node': pvenode.parse_node(s.get('proxmox_node', [])) if 'pvesm' in tools else None, 'podman_rootless': _podman(s.get('podman', [])), 'access': parse_access(s, tools), **wlread.read(s),
            'toolbox': tbadapters.sections_of(s)}


def measure(db, conn: Conn, host, actor: str) -> dict:
    name = security.known_host(conn, host)
    try:
        health = tbadapters.health_body(tbadapters.health_checks(conn, name))
    except Exception:                              # noqa: BLE001  the Toolbox never holds up a reading
        health = ''
    res = deploy.run(db, name, script(health), [], kind='security', ref='infra-measure', mode='report', actor=actor, timeout=300)
    if res['status'] != 'ok':
        return {'ok': False, 'host': name, 'error': (res.get('output') or res['status'])[-500:], 'run_id': res.get('run_id')}
    data = parse(res.get('output') or '')
    if data is None:
        return {'ok': False, 'host': name, 'error': 'the reading was cut short: nothing was recorded', 'run_id': res.get('run_id')}
    now = int(time.time())
    readings.save(conn, name, 'infra', now, 'measure', data)
    from .infragraph import rebuild
    rebuild(conn, name)
    try:
        tbadapters.refresh(conn, name, data)       # each Toolbox tool's status; an adapter that fails says so, and the reading stands
    except Exception:                              # noqa: BLE001
        from . import errlog
        errlog.trace()
    try:
        from . import tbfeeds
        tbfeeds.ingest(conn, name, data, now)
    except Exception:                              # noqa: BLE001
        from . import errlog
        errlog.trace()
    try:
        from . import accessrules                  # the StorageForge network rules' counters, for its Traffic tab
        accessrules.ingest(conn, name, data, now)
    except Exception:                              # noqa: BLE001
        from . import errlog
        errlog.trace()
    try:
        from . import lockdown                     # the lifeline, a console unlock, the exposure check after an enforce: audited once each
        lockdown.heard(db, conn, name, data, now)
    except Exception:                              # noqa: BLE001
        from . import errlog
        errlog.trace()
    return {'ok': True, 'host': name, 'measured_at': now, 'run_id': res.get('run_id')}


def reading(conn: Conn, host: str) -> dict | None:
    from . import apipangolin
    return apipangolin.fill_newt(conn, host, security.measurement(conn, host, 'infra'))       # a running Newt's routes, from Pangolin's API when connected


def off_hosts(conn: Conn) -> list[str]:
    return list(alerts.get_setting(conn, OFF_KEY) or [])


def set_off(conn: Conn, host, off: bool, actor: str) -> dict:
    name = security.known_host(conn, host)
    hosts = set(off_hosts(conn))
    (hosts.add if off else hosts.discard)(name)
    alerts.set_setting(conn, OFF_KEY, sorted(hosts), actor[:60])
    return {'ok': True, 'host': name, 'off': off}


def tick(db) -> int:
    """Hosts with deploy access that are due. One bad host must not hold up the rest."""
    from . import errlog
    conn = db.connect()
    done = 0
    try:
        off, now = set(off_hosts(conn)), int(time.time())
        for row in deploy.access(conn):
            host = row['host']
            if host in off or row.get('state') != 'ready' or not deploy.ready(conn, host):
                continue
            at = readings.last_at(conn, host, 'infra')
            if at is None or now - at >= MEASURE_EVERY:
                try:
                    done += bool(measure(db, conn, host, 'system')['ok'])
                except Exception:
                    errlog.trace()
    finally:
        conn.close()
    return done
