# Infrastructure map

The **Map** view: networks, firewalls, listeners, containers, VMs and VPNs across your hosts, drawn from what those hosts report. The **Infra** panel holds the same facts as lists. A plan is [the roadmap](../archive/roadmaps/infrastructure-platform-roadmap.md); this page is what exists.

## How it knows

Nothing sends a packet to find out what exists. There is no scanner in here, by design.

| Fact | Read by | Needs root |
| :--- | :--- | :--- |
| Interfaces, addresses, routes, neighbours, bridges, DNS, listeners | The scan, as the scan user | No |
| Firewall rules, which process owns a listener, clients on storage ports | A signed read-only **measurement**, every 6 hours or when you ask | Yes |
| libvirt, Incus, LXC, Proxmox guests, other users' rootless Podman | The same measurement | Yes |
| WireGuard public keys and peers, Tailscale, proxy sites and upstreams | The same measurement. Never a private key, a preshared key or a password | Yes |
| Other private networks and access proxies: see [what each tool says](#private-networks-and-access-proxies-what-each-tool-says) | The same measurement, from each tool's own status or configuration, without its credentials | Yes |
| Docker and Podman containers | The scan | Depends on the host |

A host with no deploy access gets the unprivileged layers, and says what it could not read. A command that fails makes that part **not readable**, which never reads as empty. Alpine, TrueNAS and XCP-ng say which layers they are missing. Turn the measurement off for one host through `POST /api/infra/settings`.

Every node and line says how it is known:

| Shown | Means |
| :--- | :--- |
| Solid | **Certain:** read on this host. **Confirmed:** across hosts, because an address or public key matches |
| Dashed | **Inferred:** the same subnet, or an entry in a neighbour table. Unscanned devices are placeholders, never hosts |
| Long dashes | **Placed by hand,** and never confirmed by a scan |

Select anything to see the evidence: which host said so, and from which command.

## Who can reach a port

The exposure engine works from the bind address, then the firewall, then Docker's NAT, then which of the host's networks can reach it. It reads nftables, firewalld, ufw and iptables into one model.

| Level | Means |
| :--- | :--- |
| This machine only | Bound to loopback |
| Blocked | The firewall drops it from every network this host is on |
| VPN only, Private networks, Any address | Who can reach it, widest network first |
| Unknown | Could not be worked out, and it says why |

A wrong "not reachable" is worse than no answer, so unreadable rules and rules it could not understand give **Unknown**, and never **Blocked**. A published Docker port goes through the forward chains, which is why ufw does not stop it, and the map shows that with the rule that decides.

### Tunnels: public with no port open

A tunnel (Cloudflare Tunnel, frp, ngrok, Pangolin's Newt) dials out from the host and carries requests back in. What it publishes is public with no port open on the host or the router, and no firewall rule on the way stops it. Nothing in a firewall reading shows that, so it is read from the tunnel's own configuration, without the lines that hold its credentials, and from which tunnel programs run.

- A listener that a running tunnel on the same host sends requests to is **Any address**, whatever its bind address and the firewall say. The row names the tunnel and the public address, and keeps what the level was without the tunnel.
- The Exposure panel lists each thing a tunnel publishes, where it sends it, and through what. A tunnel that sends requests to another machine is listed here and does not change this host's listeners.
- A tunnel whose routes are kept at its server (a `cloudflared` run from a token alone, or Newt) is **Unknown**: StorageForge cannot read what it publishes from the host. So is a tunnel that is configured and was not running at the last reading: it is public whenever it runs.
- The Security overview says the same in a sentence for each host. It does not change the host's state: publishing a service is a choice, and the view cannot tell a tunnel you want from one you do not.
- A `cloudflared` or `newt` that was started with its token or secret as an argument is named: every account on the host can read a command line. Only the program's name leaves the host, never the line.

frp's `stcp`, `xtcp` and `sudp` proxies are not listed: only a visitor that holds the same key reaches them.

Read from configuration and tested with unit tests only. The lab has no check against a real Cloudflare, ngrok or Pangolin service: **not lab-tested**.

## Private networks and access proxies: what each tool says

The measurement asks each tool on a host for its own account of itself, and the map draws it. A tool that is not installed adds nothing. A tool that fails, or prints something that cannot be read, shows as **here, and its status could not be read**: it never fails the scan and never hides the others. A number a host prints as text (a port, a time, a size, a count, an id, an HTTP status, an NTP stratum, an alert's severity, a clock offset) is read only as plain ASCII digits, as many as the field can hold: three for an HTTP status, a stratum or a severity, five for a port, twelve for a time, a count, an id or a Proxmox guest's memory in MiB, eighteen for any other size, for a Docker volume size (such as `1.5GB`) fifteen digits with up to six decimals, and for chrony's offsets an optional sign, twelve digits and up to nine decimals. One that is longer, or written with other characters such as `²`, another script's digits (`٣`), `1_000`, `1e3`, `nan` or `inf`, is read as unknown (none, or 0 where the field counts from 0), and a line that means nothing without it, such as a listener without its port, is left out. The lines beside it are read as usual, and the reading is recorded. YAML and JSON documents a host prints are read with bounded size (after alias expansion) and depth, and numbers inside them follow the same field bounds with non-finite floats read as unknown; a document beyond the bounds is left out of its section only.

| Tool | Read from | What is read |
| :--- | :--- | :--- |
| Tailscale | `tailscale status --json` | Peers, online or not, direct or relayed, routes, exit nodes |
| Headscale | `headscale nodes list -o json`, on the server | Every node, with routes approved, waiting and served |
| NetBird | `netbird status --json` | Peers, direct or relayed, the networks behind them, the management server |
| ZeroTier | `zerotier-cli -j info`, `listnetworks`, `peers` | The networks joined, this host's address on each, and its peers by node id |
| Nebula | `/etc/nebula/config.yml` and `nebula-cert print -json` of the host certificate | Whether it is a lighthouse or a relay, the lighthouses and hosts it names, networks reached through another host (`unsafe_routes`), and from the certificate its name, address, groups, the networks it may route and when it ends |
| Netmaker | `netclient list -l` | Each network and this host's address on it, and its peers by WireGuard key. A peer allowed more than its own address is a gateway to those networks |
| strongSwan | `swanctl --list-sas` and `--list-conns` | Each tunnel that is up with the networks at both ends, and each connection that is configured and down. A remote end that was handed a virtual address is a client |
| OpenVPN | The server's status file, and its CA where it is kept beside it (easy-rsa's `index.txt`, the CRL, the CA and server certificates) | Clients connected with their addresses and the networks behind them. Certificates valid, revoked, ended and ending within 30 days, and until when the CRL is good |
| OpenZiti | `ziti-edge-tunnel tunnel_status` | The identities the tunneler has loaded, and the services each may dial or is the exit of |
| Teleport | `tctl status`, `tctl get nodes`, `/etc/teleport.yaml`, `tsh status` | The cluster and version, the nodes it knows with where each answers, which services this host runs, and until when a sign-in is valid |
| Boundary | `boundary targets list` where a token is at hand, and the controller or worker configuration | Targets with address and port, and what this host is to Boundary |
| Pomerium | `/etc/pomerium/config.yaml` | Each route, where it sends requests, and who it lets in |

**What does not leave the host.** These files and outputs hold keys, tokens and people's names, so they are cut on the host before anything is sent, and cut again by the same rule on the server:

- From a configuration file, every line that names a credential goes with everything that belongs to it: the block under it, the list under it, a quoted value that runs over several lines, and any PEM block. That covers keys, tokens, cookies, request headers, database addresses and a password written into a URL. A route or setting whose own line contains such a word (a site called `keycloak.example.com`, say) is dropped with it, and so is not shown.
- From strongSwan, every identity is replaced before it is sent: a certificate subject, an EAP or XAuth name. Where a client connects from is not kept.
- From Teleport, only the fields that are read are sent: a label, a command, a login or a user name stays on the host.
- From Boundary, a target's description and the credentials it is given are emptied.
- From Pomerium, an email address in a policy is replaced on the host. A policy is told by what it asks for and how many (`by policy: domain, email`, `2 domain(s)`), never by who.
- From an OpenVPN CA, the common name of each certificate is read and nothing else of its subject. No key file is opened.

**On the map.** Each network on a host is a **VPN** row that says what was read in a sentence. Its peers are lines:

- A peer whose address a scanned host has is that host, **confirmed**. So is a Netmaker peer whose WireGuard key a scanned host holds, and a ZeroTier peer whose node id a scanned host said is its own.
- A ZeroTier peer that was not scanned as a ZeroTier node, and is reached at an address a scanned host has, is drawn as that host and marked **inferred**: behind one address there can be more than one machine.
- Any other peer with an address is a placeholder, **inferred**. A peer known by a key alone that no scanned host holds is not drawn.
- A network behind a peer (a NetBird or Tailscale route, a Netmaker gateway, the far end of an IPsec tunnel, a Nebula `unsafe_route`) is a second line that names the networks.
- Nebula has no status command. Its lines say what the host is configured to reach, and never that a peer is up.

Each access proxy is an **ACC** row with its targets. A target at an address a scanned host has is drawn to that host, confirmed; one known by a name that a scanned host also has is inferred. A Pomerium route that lets anyone in without a sign-in (`allow_public_unauthenticated_access`, or a policy that accepts everyone) is marked **public** and listed on the row. It is not yet counted by the exposure engine: the Exposure panel and **Can A reach B?** do not know about it.

**In the console.** A host's address on a private network is offered by that network's name. The name comes from what the tool said its interface and address are, so a Nebula interface called anything, or a Netmaker one, is named correctly once the measurement has run; before that only the interface's name is used.

Built, not lab-tested. Nebula is read against the real `nebula-cert` 1.12.0 and the OpenVPN CA against one made by the real `openssl`. Every other tool is read against samples taken from its documentation or source, since none is installed where the tests run. Lab tier 22 has checks for ZeroTier, Nebula, strongSwan, an OpenVPN CA and a Pomerium configuration; they are written and have not run. Netmaker, OpenZiti, Teleport and Boundary have no lab check: the lab runs none of their servers.

**Can A reach B?** walks a packet's path: out of A, across anything between, into B, naming the first rule that decides it. It is worked out from the configuration and tested against nothing: anything between hosts that was not scanned is listed as a blind spot.

## Planning from it

Select something and stage a step. The **What this would do** panel draws it on the map, in outline, before anything is saved:

- Which listeners become reachable from further, or less far.
- Duplicate addresses and port clashes.
- Anything that would cut StorageForge's own SSH path. That counts as blocked unless a rollback timer is staged.

Then **Stage in Changes**, where it is an ordinary step with a Report and an Apply. The overlay is analysis of configuration, and the Report on the host has the last word.

| Step | Does |
| :--- | :--- |
| `fw-rule` | A rule in whichever firewall the host runs, so that firewall still lists it. `forward` is for published ports: it goes in `DOCKER-USER` |
| `fw-fence` | Only these clients may reach these ports, in a table ahead of any other firewall |
| `fw-nat` | An IPv4 port forward (`dstnat`) or source NAT (`srcnat`), matched by protocol, port, interface, addresses and address lists. One file per rule, loaded whole into nftables or iptables and again at boot. See [network devices](network-devices.md#changing-a-device) |
| `fw-set` | Add an address, network or range to an address list, or take it off: an IPv4 and an IPv6 set that `fw-nat` and `fw-list` match on |
| `fw-list` | Drop what comes in from, or goes to, an address list, ahead of `fw-rule`'s rules. Forward matches the port a container was published on |
| `net-bridge`, `net-vlan`, `net-mtu` | With NetworkManager or systemd-networkd |
| `net-bond` | A bond over interfaces, in a mode you choose (`active-backup` if empty; `802.3ad` needs the switch set up for LACP), with an address or DHCP. See [networks](#networks-in-the-hosts-own-files) |
| `net-address` | Give an interface an address, or take one off. An address another file sets is not taken off: the step names the file |
| `net-route` | A route to a network through a gateway, with a metric, on the interface that reaches the gateway if none is named; or take one away. `0.0.0.0/0` is the default route |
| `net-dhcp` | DHCP on or off for IPv4, IPv6 or both on an interface. Off leaves it with the addresses set for it, and the check warns when there are none |
| `wg-peer` | Add or revoke a WireGuard peer, with where to call it and a keepalive where it cannot call back |
| `wg-interface` | Make a WireGuard interface and its key pair on the host, or remove them. The private key is made on the host and never leaves it. An interface StorageForge did not make is left alone |
| `wg-rotate` | One half of a key rotation on an interface StorageForge made. `prepare` makes a second key pair on the host, beside the one in use. `switch` starts using it, and only if it is the key the peers were given. `cancel` removes a second key that was never used |
| `tailscale` | Join a tailnet with an auth key from the vault, or leave it. With a control server named it joins through Headscale, with a pre-auth key `vault headscale-key` made there |
| `netbird` | Join a NetBird network with a setup key from the vault, read by `netbird up --setup-key-file`, or leave it: `netbird deregister` also removes the peer at the management server. See [joining a private network](#joining-a-private-network) |
| `zerotier` | Join or leave a ZeroTier network by its id. No secret is involved. The step does not authorise the node at the controller, and says which node id to authorise there |
| `nebula` | Write a host's Nebula configuration and its CA certificate, have `nebula -test` read them, and run Nebula as a unit of its own, as a lighthouse if asked. The host certificate comes first, from `vault nebula-issue` |
| `openziti` | Enroll the host as an OpenZiti identity from a one-time token in the vault, read by `ziti-edge-tunnel enroll --jwt FILE`, or remove the identity and its key |
| `container` | `docker run` or `podman run` with a fixed name. It will not replace an existing container |
| `vm` | `virt-install --import` from a disk you already have, with its console on loopback |
| `os-install`, `os-boot`, `os-remove`, `os-running` | A second operating system on the host itself, beside the running one, which of them starts, and a step that stops a plan in any system but the one it is for. See [host migration](host-migration.md#a-second-system-beside-the-first) |
| `dux-install`, `desktop-profile` | A desktop for a user: Dux with a chosen compositor, and a profile of keys, window rules and displays kept on the server. See [host migration](host-migration.md#a-desktop-on-it) |
| `vm-create` | A new VM from a cloud image: the image checked against its publisher's checksum, copied to a new root disk, data disks, and a cloud-init login for your SSH key. Fields can come from a [VM spec](host-migration.md#creating-vms). Never writes over a disk or a VM that is there |
| `packages` | The packages another host was given on purpose, installed with the same package manager. Reports first, never removes a package, never adds a source |
| `workload-action`, `workload-remove` | Start, stop, restart, snapshot. Removing keeps volumes and disks, and takes `--destructive` |

A step that could cut StorageForge off can carry a rollback timer. The script journals how to undo it and starts a systemd timer. Only a second signed run stops that timer, and that can only happen if the path still works.

The timers belong to `storageforge-fwrules`, which from its version 2 keeps one per concern, each with a journal of its own: `sf-fw-rollback` (`/etc/storageforge/firewall/journal`) for firewall rules, the storage network rules and network steps, and `sf-lock-rollback` (`lock.journal`) for the management lockdown table, so a change of each in one window is undone or confirmed apart. Arming a timer also writes `pending.<unit>` with its deadline, and confirming takes it away. A systemd timer started for one run does not survive a reboot, so the boot unit first undoes every journal that is still pending, and only then loads the rules, the share fences, the NAT and list rules, the storage network table and the lockdown table again. A journal with a line that is not a call of `storageforge-fwrules` itself (a network step's: `networkctl`, `nmcli`, `netplan apply`, `ifup`) cannot run that early, so boot leaves it pending and a second unit, `storageforge-fwrules-late.service`, undoes it once NetworkManager, systemd-networkd or ifupdown is up (`network-online.target`); until then the host runs as it did before the reboot. The copies such a line puts back (an address or DHCP file a step took away) are kept in `/var/lib/storageforge/undo`, not in `/run`, which a reboot empties, and confirming removes them. Each line counts as undone only when every command in it worked: a line that fails is kept in `journal.failed` (or `lock.journal.failed`), logged, and the reading reports how many there are, so a person can finish it by hand. With that, **a change nobody confirmed does not outlive a reboot**. Version 1 kept it when the host rebooted inside the window. `confirm` says `FW-ROLLBACK nothing-pending` and fails when no timer and no marker is left (the timer fired, or a reboot undid it), so the plan is not marked as deployed. Arming again while a timer runs keeps its deadline; a marker with no timer behind it, or past its deadline, is written anew. `storageforge-fwrules version` prints 2, and the infrastructure reading (from `storageforge-fwrules state`) reports the version (1 for a host still on the program from before, which has no such command), which units are armed, the lines that could not be undone, and when the lockdown was last taken off at a console. The program also has `lock-check`, `lock-set`, `lock-back` and `lock-off` (for a console: it takes the lockdown table away, keeps it aside, logs it and leaves `lockdown.local-off`, which the reading reports), and `confirm-check UNIT`, which prints the unit's state, the table it guards and its counters. Tested in a network namespace with the real `nft` and in a container that Docker restarts; not run on a real host's reboot.

### Networks in the host's own files

Built, not lab-tested (the [lab checks](kvm-lab.md) of tier 26 are written and have not run).

A scan reads what the host's network files say beside what the kernel has: netplan (`/etc/netplan`), systemd-networkd (`/etc/systemd/network` and what netplan writes into `/run/systemd/network`), NetworkManager (`nmcli`, one connection at a time) and ifupdown (`/etc/network/interfaces` and `interfaces.d`). It reads as the scan user, so a file only root can read (netplan wants its files closed so, and NetworkManager its keyfiles) is listed as unreadable, never taken as empty: what netplan rendered for networkd or NetworkManager still shows. The **Network** panel lists, per interface, where it is set up, DHCP for each family, its addresses and routes, and whether it is there now. On the map each interface says where it is set up and which configured addresses it does not have, and an interface that is set up and not there (a bond not made yet, a port unplugged, a name mistyped) is drawn in outline as *configured, not present*.

`net-bond`, `net-address`, `net-route` and `net-dhcp` work out on the host which system keeps the network, in this order: netplan where it has files (it writes for networkd or NetworkManager itself), NetworkManager when it runs, systemd-networkd when it is active, ifupdown. Each writes in that system's own way and applies the change now:

| System | Where a change goes | Applied with |
| :--- | :--- | :--- |
| netplan | a file of its own, `/etc/netplan/90-storageforge-*.yaml`, mode 600, checked by `netplan generate` before it is kept | `netplan apply` |
| NetworkManager | the connection on the interface (`+ipv4.addresses`, `ipv4.routes`, `ipv4.method`), or new `sf-` connections for a bond | `nmcli device reapply`, `nmcli connection up` |
| systemd-networkd | a drop-in beside the `.network` file that manages the interface, or `05-sf-` files for a bond so they come before any other file that matches its ports | `networkctl reload` and `reconfigure` |
| ifupdown | a file of its own in `interfaces.d`, which `/etc/network/interfaces` must read with `source`; routes in `/etc/storageforge/net/routes`, put back by an `if-up.d` hook each time the interface comes up | `ip` now, `ifup` for a bond or DHCP |

What another file says is not edited. An address or route set elsewhere, or how an ifupdown interface gets its address, is left to a person, and the step names the file. On a host with none of the four, the step says nothing would keep the change across a reboot and makes none.

A change that could cut StorageForge off needs a rollback timer, or the host refuses it: a bond over the interface StorageForge comes in on, DHCP on or off on that interface, taking off the address it reaches, and a route that covers the address the session comes from. The timer is the one firewall rules use: the change is journalled first, and only the plan's second signed run, which can only get through if the path still works, stops it. With systemd-networkd, `net-dhcp` sets `DHCP=` to the one family asked for, or to `no`.

### Joining a private network

Five steps join a host to a private network that something else runs, and take it out again: `tailscale`, `netbird`, `zerotier`, `nebula` and `openziti`. All are built and none is lab-tested: lab tier 22 is written and has not run. What they have in common:

- **The program is installed already**, except Tailscale, which the `tailscale` step installs with its own script. Each of the others has a package source of its own to add, and that is your choice to make.
- **A secret is never on a command line.** It is in the vault, reaches the host with `vault send-secret`, and the program is given the name of a file. How each program takes it is in [Secrets for plan steps](security.md#secrets-for-plan-steps).
- **A second run changes nothing**, and a host that is already on another network of the same kind is left there and said so.
- **Leaving is the same step with state `absent`.** What stays behind at the network's controller is said in the step's output, because the step does not always remove it there.

| Step | What it does not do |
| :--- | :--- |
| `netbird` | A NetBird older than `--setup-key-file` is refused. One too old for `netbird deregister` is disconnected, and its peer stays listed at the management server |
| `zerotier` | Authorise the node: a private network lets it in only once its controller has. Remove the node from the controller's member list when it leaves |
| `nebula` | Issue or revoke a certificate (`vault nebula-issue`, `vault nebula-revoke`), open the lighthouse's UDP port in a firewall, or touch a Nebula that was set up by hand: a `config.yml` it did not write and a running `nebula.service` are left alone |
| `openziti` | Make the identity or its token at the controller, or delete the identity there when the host leaves. Its service hands out names in 100.64.0.0/10 by default, the range Tailscale and NetBird use |

**There is no step for Netmaker.** `netclient join -t TOKEN` is the only way it takes its enrollment token: no file, no standard input, no environment variable. A token on a command line is readable by every account on the host, so the step is not built until netclient can read the token from a file.

**Nebula** has no control server. Its certificate authority is kept by StorageForge:

1. `storageforge-index vault nebula-ca NAME --networks 10.9.0.0/24` makes the CA. Its key is a vault key (in the key enclave where there is one, and it signs there), and its certificate is public.
2. `storageforge-index vault nebula-issue NAME --host HOST --address 10.9.0.5/24` has the host make its own key pair in `/etc/nebula` (the private key never leaves the host), signs a certificate for the public half, and writes the certificate back. An address belongs to one name until that name's certificate is revoked.
3. The `nebula` step writes the configuration: the lighthouses (`10.9.0.1=lh.example.org:4242`), what is allowed in (`icmp, tcp/22, tcp/443@web`), and whether this host is a lighthouse. A lighthouse listens on UDP 4242 unless told another port.
4. `storageforge-index vault nebula-revoke NAME HOSTNAME` revokes a certificate. Every other host refuses it once the `nebula` step has run on it again, which writes the list of revoked certificates into its configuration.

The certificates are Nebula's version 1 format (one IPv4 address per host), which every Nebula reads. Version 2 certificates, with IPv6, are not written.

**Headscale** is Tailscale's control server run by the site. `storageforge-index vault headscale-key NAME --host SERVER --hs-user 1` makes a pre-auth key on the server over SSH and stores it as the secret `NAME`: it is never printed. The `tailscale` step then joins with it when its control server field names the Headscale server. A scan of the server reads each node's routes: approved, advertised and still waiting for approval, and served.

## StorageForge's own network

StorageForge can build a WireGuard network of its own between the hosts you choose, on the interface `sf0` and UDP port 51903. It needs no outside service. Its page is **Infrastructure → Storage network**: make the network, add and remove members, see per member what the readings confirm, rotate a key, set up the controller's own end, read the findings, and save the plan, which then opens in Changes. Changing anything there asks for your password again; an account that may only look sees the members and no buttons. The same steps through the API:

1. `POST /api/sfnet` makes the network. It picks a range that no scanned host has an address or a route in, and never `100.64.0.0/10`, which Tailscale and NetBird use. Give `range` to choose one yourself, and `topology: "hub"` where hosts should meet only at a hub.
2. `POST /api/sfnet/members` with a `host` adds a scanned host. It gets one address for good. The other members call it at the address scans reach it at; give `endpoint` for another, or `reachable: false` for a host behind a NAT of its own, which then calls the others and keeps the path open.
3. `POST /api/sfnet/plan` saves a change plan. The first plan makes `sf0` and a key pair on each new member (`wg-interface`). Run it, and take a new infrastructure reading: the reading brings back each host's public key, and the host becomes active.
4. `POST /api/sfnet/plan` again writes the peers (`wg-peer`), each with the preshared key of its pair. Each host trusts a peer for that peer's one address and nothing more, so a host that is taken over cannot answer for another's address. After the next reading `GET /api/sfnet` shows, per host, which peers are confirmed by key and which have their preshared key.

What it holds to:

- **Private keys stay on their hosts.** The controller stores ranges, addresses and public keys. The step never prints the key, and its file is readable by root only.
- **A key is taken from a reading once.** If an active member later shows a different key, nobody is told to trust it. It is a critical notification, because either the interface was made again by hand or it is another machine.
- **A peer nobody asked for is a notification,** and the next plan revokes it.
- **Each pair of members has a preshared key.** WireGuard mixes it into every handshake beside X25519, which is designed to keep traffic recorded today sealed from someone who later breaks X25519 with a quantum computer but does not have the key. The controller makes one per pair in the vault (32 random bytes) when it saves a plan, so a plan is refused while the vault is locked: no peer is set up without its key. Each key is released to the two members of its pair only, for the `wg-peer` and `sfnet-link` steps. A plan names the key and never holds it: the apply sends it on the signed runner's stdin, like any [plan secret](secrets.md), and the step hands it to `wg` through a private file removed straight after. On the host it is kept for restarts in `/etc/wireguard/sf0.psk/` (root only), not written into `sf0.conf`, and put back when `sf0` comes up by the line `PostUp = /usr/local/sbin/storageforge-wg-psk %i /etc/wireguard`, which calls a small program the `wg-peer` and `wg-interface` steps install. The line holds no `#`, because wg-quick reads everything after one as a comment. An earlier release wrote the loop into the line itself, so `sf0` failed to come up after a restart; the next run of either step replaces that line. Readings say only whether a peer has a key. `GET /api/sfnet` shows under `psk.pairs` whether each pair's two ends hold the current key. An end counts only on proof: a member once its `wg-peer` step has printed that `wg` took the key (`storageforge-psk-set <name>`, kept from the apply's output even when a later step failed), the controller's link once its report names the key `wg` took from it, after the key was made, on every entry it lists for the other member (two while that member's peers prepare a key rotation, the next key alone once the plan switches it), one of them the entry with the member's address: its `/32`, or the whole range for a hub when the controller is a spoke. Being sent the key is not enough, since the step can fail after it, and neither is **controller/apply** asking the link for it, since the link may refuse it or stop before it. The link keeps the name of each key it gave a peer, and when, in `sf0.psk.refs` beside its private key (root only; names, never keys), and reports it on that peer's line; a link from an earlier release reports none, so the controller's end of its pairs stays pending until the new link is installed. Until then the end shows as pending, and the next plan sets it again; a pair without one is the warning notification `sfnet-psk`, and the next plan gives it one. A pair whose two ends show a key that no apply has confirmed (`pending` under `psk.pairs`) is the same notification, as "not yet confirmed", and the crypto inventory lists it as needs action with its key, not as X25519 alone. That is every pair right after upgrading from a release that did not record this proof: once after the upgrade, save the network plan, deploy it to every member, and run **controller/apply**.
- **Preshared keys change with the member keys,** and when you ask. Rotating a member's key gives each of its pairs a new key at the first of the rotation's plans, staged at both ends. **New preshared keys** on the network page (`POST /api/sfnet/psk`, with `{"host": "…"}` for one member's pairs or nothing for every pair; it takes `security.manage` and asks for your password again) makes new keys for the next plan. The old key is removed from the vault once the new one is on record, and a pair's ends are staged again until the apply has given each its new key.
- **A pair is down while its two ends hold different keys.** WireGuard holds one preshared key per peer, so a pair's link stops from when one end takes the new key until the other has it too. A session already up carries on until its next handshake (at most about three minutes), then the pair is down. Between two hosts both ends are in the same plan, one after the other, so the window is normally seconds within that run. A pair with the controller's link is different: the host's end changes when the plan's apply reaches it, the controller's end only at **controller/apply**. So deploy the plan first, and run **controller/apply** straight after it (`GET /api/sfnet` shows `controller.pending`); until then, the controller's pairs with that host are down after their next handshake, and so are the controller's own SSH connections over the network, which fall back to the hosts' normal addresses. An end that failed or could not be reached keeps the old key, and its pair stays down: take a new reading and plan again, which stages that end again until it has proved it took the key (and apply the controller for its end). If the key itself is in doubt, press **New preshared keys** for that member, then plan, deploy and apply the controller again.
- **A key changes only when you ask.** `POST /api/sfnet/members/rotate` marks a member, and the plans that follow do the rest in three runs, each after a new reading: the host makes a second key pair (`wg-rotate`, `prepare`) and the reading brings back its public half; every peer learns the new key, with no address on it yet; and when the readings show that every peer knows it, the host switches (`wg-rotate`, `switch`) and its peers move its address to the new key and drop the old one in the same plan. The member keys interrupt nothing until the switch; the new preshared keys of the first plan do, pair by pair, as the item above says. The old private key is deleted from the host at the switch. `{"cancel": true}` takes a rotation back before the switch. A second key that appears on a host without being asked for is not taken: it is a notification, and the next plan removes it.
- **A host that leaves** (`POST /api/sfnet/members/remove`) comes off every other member at the next plan and loses its interface and key. Its address is never given to another host.
- **Open the port.** Peers call UDP 51903; add a `fw-rule` step where a firewall is in the way.

A machine that already has an interface called `sf0` that is not WireGuard is left alone. Compose uses `br-sforge` for new installations. Existing sites can pin `STORAGEFORGE_BRIDGE=sf0` until their next maintenance window. To migrate, stop the stack with `docker compose down` (preserve its volumes), remove old sf0 egress hooks with `sudo STORAGEFORGE_BRIDGE=sf0 docker/egress-firewall.sh --remove`, and update host firewall rules and the site's bridge setting to `br-sforge`. Recreate the stack and reapply its egress firewall before joining WireGuard.

### The controller as a member

The controller can be a member too, so that its own connections to the hosts can go over the network. There are two ways.

**In Docker: the link.** Start the stack with `docker-compose.sfnet.yml` as well:

```sh
docker compose -f docker-compose.yml -f docker-compose.sfnet.yml up -d
```

That adds the `sfnet` service, a small container that shares the server's network, runs as root with the one capability `NET_ADMIN`, makes `sf0` there and keeps its private key in a volume only it mounts. The server stays unprivileged and never sees the key. It writes what it wants (an address, a port, peers by public key) to one folder and reads what the link reports from another; the link checks every line before it acts and never repeats one. The controller's preshared keys are the one secret the server hands the link: one file per key in `sf0.psk.d` beside the want file, mode 0640 in a folder of mode 0750, which the link reads through the server's group (`group_add` in `docker-compose.sfnet.yml`). Writing them takes the vault, so `controller/apply` is refused while it is locked once the controller has peers. The link reports only whether each peer has a key and the name of the key it gave it, never the key. When it cannot do what it was asked, its report is shown on the network page and raised as the warning notification `sfnet-link`. The Docker host needs WireGuard in its kernel. Then:

1. `POST /api/sfnet/controller` makes the controller a member. It gets an address like any host.
2. `POST /api/sfnet/controller/apply` hands the link what the interface should be, with its peers' preshared keys. This is the controller's half of every plan: do it whenever `GET /api/sfnet` shows `controller.pending`, as after a host joined, left or rotated its key. The link acts within five seconds, and its report brings back the controller's public key.
3. Save and run the plan for the hosts as before, so they learn the controller's key.

By default the controller calls the hosts and keeps each path open, so no port needs to be published. Where hosts must call it, uncomment the `ports` lines in `docker-compose.sfnet.yml` and give `{"endpoint": "<the Docker host's address>"}` when it joins. The controller's key is rotated like a host's (`/api/sfnet/members/rotate` with the host `StorageForge controller`, then apply), and `/api/sfnet/members/remove` followed by an apply removes its interface and key. If the server container is restarted on its own, the link notices that its network is gone, stops, and Docker starts it again in the new one.

**On a host, with no container: the host is the member.** Where StorageForge runs directly on a machine that it also scans, add that host like any other and say that the controller runs on it: `POST /api/sfnet/controller` with `{"on": "<host>"}`. Nothing else is needed, since the controller then uses that host's `sf0`. For a controller on a machine it does not scan, `storageforge-index sfnet link` prints the link program: run it as root as a service (`storageforge-sfnet-link run`) with `SF_WG_WANT` and `SF_WG_STATE` set to two folders, the first writable by the StorageForge user (the preshared keys are written there, readable by its group) and the second by root only, and start the server with `STORAGEFORGE_SFNET_WANT` and `STORAGEFORGE_SFNET_STATE` naming the same two.

**After upgrading StorageForge, install the link again** where it runs outside Docker: run `storageforge-index sfnet link`, put the program it prints in place of the old one as root, then restart `storageforge-sfnet-link`. The link reports its version, and the controller says when it is older than the controller: on the network page, as the notification `sfnet-link`, and in what **controller/apply** answers. A link from an earlier release refuses the want file once the controller's peers have preshared keys ("the want file is of a version this link does not know"), and applying again cannot help until the new link is in place. In Docker nothing needs doing: the `sfnet` service runs the link of the image it was started from, and recreating the stack after the upgrade brings the new one.

`storageforge-index sfnet` prints the members and what the readings confirm.

### Signed directory and roaming peers

A roaming peer, such as a laptop that joins from wherever it is, has to learn where the members are now. The controller signs a directory of the members for it: each one's address, public key and endpoint, a sequence number that only goes up, and an expiry. It is signed with the controller's deploy signing key (`ssh-keygen -Y sign`, namespace `storageforge-sfnet-directory`), and the peer checks that signature against the key pinned in its own script, so whoever hands it the directory cannot change it.

Since 0.6.11 the directory is also signed with that key's ML-DSA-87 twin (`storageforge-signing-mldsa87`, see [Security: post-quantum signatures](security.md#post-quantum-signatures)), and the record carries it as `signer_mldsa87`. A member's `sfnet-directory` step and a pull script downloaded from this release check both; a member or peer whose openssl cannot verify ML-DSA-87 (older than 3.5, or no `openssl` at all) says so and takes the directory on the Ed25519 signature. That holds only until it has checked one: after its first ML-DSA-87 check it keeps a marker (`pq_required` in `/var/lib/storageforge-sfnet`) and from then on refuses a directory it cannot check, so an openssl swapped or removed later cannot take it back to Ed25519 alone. A member whose deploy runner said its openssl verifies ML-DSA-87 is sent the step as required from the start, and a pull script downloaded with `?require_pq=1` requires it from its first run. Delete the marker to undo it. A pull script downloaded before checks the Ed25519 signature alone: download it again. A roaming peer needs the `openssl` command (OpenSSL 3.5 or later) for the post-quantum check.

On **Infrastructure → Storage network**, under **Signed directory & roaming peers**:

1. **Sign directory** signs the directory as it stands, for 1 to 720 hours (the server holds any other value to that range). Tick **Publish it** to let anyone fetch it, without signing in, from `/sfnet/directory.json`. That address gives the signed text, its signature and the namespace and nothing else, at most 30 times a minute per address, and only while the last signing was published: otherwise it answers 404. The directory names the members' public keys, addresses and endpoints, which a roaming peer needs and an outsider could map the network with, so publishing is a choice, and signing again without the tick withdraws it. The panel says which it is.
2. **Download roaming-peer pull script** (needs the right to download scripts) gives a script with the signer key pinned in it. Run it as root on the roaming peer, by hand or from a timer. It tries `/sfnet/directory.json` on the controller first (the report URL in Settings, or the address the page is open at), then any mirror named with `?mirror=` on the download (an `http://` or `https://` URL, several allowed; `?url=` replaces the controller's address; `?require_pq=1` makes the script require the post-quantum signature from its first run), then the copy the peer took last time. It takes the first directory that verifies, has not expired and is not older than the last one it took; sets the WireGuard endpoint of each member it lists (`wg set sf0 peer … endpoint …`); and keeps the directory in `/var/lib/storageforge-sfnet` (`SFNET_STATE` names another folder).
3. **Give the members a copy** (needs `plans.edit`) saves a change plan with an `sfnet-directory` step for each active member. The step writes the signed directory, as it is when the plan runs, to `/var/lib/storageforge-sfnet/directory.json` on the host, after checking it against the signing key where `ssh-keygen` is there. A host that holds a newer one keeps it. A member that serves that file over HTTP is a mirror to name with `?mirror=`; StorageForge does not run a web server on the members for this. The step with `state: absent` removes the copy.

The same through the API: `POST /api/sfnet/directory` with `{"ttl": seconds, "public": true}`, `GET /api/sfnet/directory?script=1`, and `POST /api/sfnet/directory/plan`.

### What goes over it

Once the controller is a member, its own SSH connections to a host go over the network: scans, readings, deploys, key installs and rotations, plan runs and the console. This happens per connection, and only where the controller and the host are both active members and the readings confirm each as the other's peer by the key on record, with the right address. Then the host's SSH port is tried at its network address for two seconds; if nothing answers, the connection goes to the normal address as before, and the network is not tried again for that host for a minute. A host that is no member, is pending or revoked, or shows a key that is not the one on record is always reached at its normal address.

The SSH host key that is checked is still the one pinned for the host's normal address, whichever address carries the connection, and a host whose key was never pinned is not met for the first time over the network. In the console the route is listed first as **SSH over the storage network**, and on the map the interface carries that name. An interface that happens to be called `sf0` is not offered as a route by its name alone.

Not carried: Sends, Moves and sync run between two hosts and keep a tunnel of their own per transfer (SSH with a job key), and NFS and SMB shares are not put on the network. In the hub topology a controller that is not a hub reaches only the hubs this way, because no step turns on forwarding at a hub.

Built, not lab-tested.

### Who may reach a member: default deny

Joining the network does not open a member to every other member. Once you load the rules, each member's `sf0` takes only what StorageForge needs for itself and what a rule allows, and drops the rest. The rules are on the network page, in the **Rules** tab, and what they let through and drop is in the **Traffic** tab. Both tabs are for accounts with `security.view`; changing a rule takes `security.manage` and your password again.

Built, not lab-tested: the table has been loaded by `nft` in check mode and in a network namespace in the tests, but not on a real member with traffic going through it.

**What every member takes before any rule.** These are made for each member when the plan is written, are shown at the top of the Rules tab, and cannot be edited or put after a rule of yours:

- replies to connections the member opened itself (`ct state established,related`), and a drop of packets conntrack calls invalid;
- SSH from the controller's addresses on the member's SSH port. This carries scans, deploys, readings and the web console;
- on the controller, when it is a member, the agent receiver's port (TCP 7843) from the network's range;
- echo requests (ping) from the network's own range, at most 10 a second from each address (a bucket per source, so one member pinging hard cannot use up the probes of the others), which the path probe between members uses; more than that falls through to your rules;
- the administration ports from the operator devices' own addresses, once there is a device ([operator devices](#operator-devices-peoples-laptops-and-phones));
- ICMP errors, which path MTU discovery needs.

**Nothing crosses to SF Edge.** The same table has a forward chain that drops every packet between `sf0` (the network's interface, whatever its name) and SF Edge's interfaces, `sfe-*`, in both directions, and counts them (`sfnet-fwd-to-edge`, `sfnet-fwd-from-edge`, shown on the Traffic tab as forwarded towards or from SF Edge, dropped). A member that also runs an SF Edge site connector therefore never joins the two networks. Nothing else that is forwarded is touched, except on an access hub of operator devices (below): a hub still forwards between members.

**Your rules.** They are tried in order and the first one that matches decides. Nothing matching is dropped. A rule matches on:

- **from**: addresses, CIDRs, ranges (`10.0.0.1-10.0.0.9`), a member (`member:nas`), a rule list (`@office`), or `any`. An allow rule must say where from: there is no rule that lets everyone in by default, and a rule with `any` is flagged as public to everyone;
- **to**: the members it is loaded on. Without it, the rule is loaded on every member;
- **protocol and ports**: `tcp`, `udp` or `icmp`, and ports or port ranges for TCP and UDP;
- **days and hours**: for example Monday to Friday, 08:00-18:00. A window may cross midnight (22:00-06:00). The hour is the member's own clock.

Its action is **allow** or **deny**. The other actions and match fields (country, ASN, CrowdSec, path, method, host name, signed-in user and group) are for SF Edge resources and are refused here: the network has no GeoIP or login to ask.

**Rule lists** are named sets of addresses (`office`, `backup-sites`) that several rules can name. A list a rule still names cannot be removed. A list that holds a country or an ASN cannot be used on the network.

**The findings** under the rules point out a rule that is public to everyone, a rule that comes after one that matches everything and so never decides anything, a list that is empty, and a rule that has matched nothing for 30 days. **Test a packet** says which rule would decide a packet to a member, counting what StorageForge needs for itself, before anything is saved.

**Loading the rules.** Saving the rules changes nothing on a host. **Save a plan** writes one `sfnet-rules` step per member, which opens in Changes. Each step writes the whole table `inet storageforge_sfnet` for that member and replaces it in one go, through `storageforge-fwrules`, so nothing on `sf0` is open in between. The table stands beside your host firewall: it only looks at packets that come in on `sf0`, and a host firewall can still drop what it allows.

A change to these rules always has a rollback timer, 1 to 9999 minutes (10 by default). The plan refuses to save without one, and the step on the host refuses to run without one. When the step loads the new table it keeps the old one; a systemd timer puts the old one back when it runs out, unless the next signed run from the controller, which can only happen while the controller can still reach the host, stops it. An Ansible export of this step refuses to run, because it has no rollback timer. **Take off** (`state: absent`) removes the table, with the same timer.

**Counters and the drop log.** Every rule, every source member and the final drop have a counter. The infrastructure reading brings the counters back, so the Traffic tab shows which member talks to which, which rule let what in, and how often. The counters count from when the table was last loaded. Before the final drop, the table logs dropped packets to the kernel log with the prefix `sf-sfnet-drop`, at most 10 a minute per member, so the log is a sample. The host log reading brings those lines in, and the Traffic tab lists what was dropped, from which address or member, to which port, over the last 7 days.

The API:

- `GET /api/access-rules?scope=sfnet` returns the rules, the lists, the members and the findings.
- `PUT /api/access-rules/rules/sfnet` replaces the rules, whole and in order. `PUT` and `DELETE /api/access-rules/lists/<name>` change a list. These take `security.manage` and a fresh password, and are audited.
- `POST /api/access-rules/evaluate` with a `packet` (and the draft `rules`, if any) says which rule decides it.
- `GET /api/sfnet/rules/preview?host=<member>` shows the table that member would load.
- `POST /api/sfnet/rules/plan` with `rollback` in minutes saves the plan. It takes `plans.edit`.
- `GET /api/sfnet/traffic?days=7` returns the counters and the drops, 1 to 30 days.

### Relay paths

When two members cannot reach each other but a third reaches both, their traffic goes through the third, which passes the sealed WireGuard packets on and holds no key. This is phases 2 and 4 of the [ring, relay and lockdown design](superpowers/specs/2026-12-12-ring-relay-lockdown-design.md): the members measure their paths, and while a member may relay, the end that calls a pair switches it to a relay when its direct path is down, from paths the controller signed. Nothing about the tunnel changes: the addresses each peer is trusted for (AllowedIPs), its keys and its preshared key stay as they are; only where the caller sends its packets moves. See [Relays](#relays) below for what switches and how.

**The path probe.** With **Turn the path probe on** on the network's **Paths** tab (`POST /api/ring/measure` with `{"on": true}`), the next network plan adds an `sfnet-path` step for every active member. It installs `storageforge-path`, a bash program, as `storageforge-path.service`, with its configuration in `/etc/storageforge/path.conf`. Every 2 seconds it pings each peer it would steer for over `sf0`, and reads `wg show` for the last handshake and the bytes received. It writes what it saw to `/var/lib/storageforge/sfnet-path.json`: per peer up, down or not known yet, since when, misses in a row, the round trip, the handshake time and the bytes. A path is **down** after 3 pings in a row get no answer while no bytes come in from that peer either, about 6 seconds. One answer makes it up again. The probe sets no endpoint, no route and no rule. It needs the echo rule the network's own rules have (at most 10 pings a second from each member). Where a member's last reading shows rules that would drop the pings (the storage network table without the echo rule, a `storageforge-fwrules` older than v2, or an input chain that drops by default), its peers probe it with a TCP connection to its SSH port instead: an answer or a refusal both count. Turning it off makes the next plan remove the service, its configuration and its state.

The probe runs as a systemd service. On a member whose reading shows no systemd, no step is planned, and where a step finds none it says so and installs nothing, without failing the plan: its peers probe it. Each run of the step says what it put in place, and the controller keeps that, so the next plans do not install the probe again before a reading shows it; a reading taken after it that shows no probe plans it again. The path probe is never part of the network setup a share deploy runs. A member whose host name the probe cannot carry (letters, digits, space, dot, dash and underscore, up to 63, so not an IPv6 address or a long FQDN) runs no probe and is probed by no one; the Paths tab says so for each such member, and the plan and the page work as before for the rest.

**Who probes which pair.** For each pair, the end that is harder to reach steers: one with no endpoint, then one behind NAT, then one with a forwarded port, then one with a fixed address. Ties go by name. That end probes the pair. The controller's own end runs the same probe inside its link (link version 3 and later, while the probe is on), so the pairs it calls are probed and steered from there; with an older link its peers probe the pairs with it.

**The matrix.** The infrastructure reading carries the probe's state (section `path`, up to 256 KiB, enough for 600 peers; a state the reading cannot parse shows as **could not be read**, not as missing), and **Paths** shows one line per pair from the end that probes it: up or down, since when, the round trip, who measured it, and when it was tested. A member's lines for pairs it does not probe are ignored, so no member can speak for, or hide, a pair it does not measure. The times are counted back from when the controller took the reading, by their age in the probe's own state, so a member's clock that is off moves nothing; a time stamped after the state was written is refused. A reading is taken every 6 hours unless you read a host sooner, so the matrix is a snapshot and a line is often old. The page marks a test older than 2 minutes, and a pair is neither switched nor taken back on an old line (**the last test is too old to act on**); a relay with an old leg comes after one whose legs are fresh.

**The would-be relays.** For each pair with the controller, the page says whether the pair would go direct or through a relay, and which relays it would use, best first:

1. both legs are up (a relay with a leg not measured yet comes after);
2. a failure domain that neither end and no earlier pick has;
3. the lowest round trip of the two legs together;
4. the fewest pairs the relay already carries;
5. a stable hash, so the pick is the same on every run.

A relay must have the relay role (**Relay…** on the Paths tab, `POST /api/ring/member` with `{"host", "relay": true, "domain": "rack-a"}`), except the controller itself, which may always relay, and an address both ends can reach. A pair would switch to a relay only after its direct path has been down for 60 seconds, and back only after it has been up again for 180 seconds; a better relay would replace a working one only when it is more than 30% faster for those 180 seconds. When the steered end is behind a NAT without a forwarded port, no relay can send to it, and the page says **No relay possible**. Each relay would get a UDP port from 44000-44999. A relay whose leg to either end is itself relayed, or may be in the same run, is no candidate, so the choice never makes a chain. A relay that is not of this network, a chain of two relays, or a port from SF Edge's range 41000-41999 is refused (`ringpath.validate`), and the page lists the reason; a refused pair loses only its own allocations.

The hysteresis (what each pair would be, its relay, and a better relay waiting) is kept by the controller's minute loop, not by opening the page: `GET /api/ring` and `storageforge-index sfnet paths` only read.

`GET /api/ring` returns all of it (`security.view`). `POST /api/ring/measure` and `POST /api/ring/member` take `security.manage`, a fresh second factor and a security key touch where one is enrolled, and are in the audit log. `storageforge-index sfnet paths` prints the matrix, the pairs and the relay ports, or `--json` for everything. Tested with unit tests, the probe's state machine run in Python and in bash against the same test vectors, the probe against stand-in `ping` and `wg`, and its step against a stand-in `systemctl`. Not run on real hosts or in the KVM lab.

#### Relays

**Who relays.** A member relays only when you give it the role (**Relay…** on the Paths tab), and only while the path probe is on. The controller's link never relays. A relay is a candidate for a pair only when it can reach the end the pair is called at (the callee) by that end's own endpoint in the network: an address of the same family as its own (an IPv4 relay never forwards to an IPv6 endpoint), and a public one unless the relay is in the callee's failure domain, so a relay never sends UDP into a LAN of its own on someone else's behalf. The Paths tab lists every candidate refused and why.

**What the plan puts on a relay.** For every pair with a candidate, the network plan stages a port on each of its relays ahead of need (44000-44999; a pair and relay keep their port across plans), and on a relay member whose ports or targets are not the ones in place it adds an `sfnet-relay` step. The step:

- installs `socat` if it is missing, and writes one systemd unit per port, `storageforge-relay@PORT.service`: `socat -T 60 UDP4-LISTEN:PORT,fork,reuseaddr,max-children=12 UDP4:CALLEE:PORT` (UDP6 for IPv6), with `DynamicUser=yes`, an empty `CapabilityBoundingSet`, `NoNewPrivileges`, `ProtectSystem=strict`, `RestrictAddressFamilies=AF_INET AF_INET6`, `MemoryDenyWriteExecute`, `TasksMax=16` and `MemoryMax=32M`. socat forks a process per source address and port; `max-children=12` keeps it below its task limit, where a fork would fail and socat would exit, so a flood from spoofed sources makes new sources wait rather than stopping the relay, and a source idle for 60 seconds is let go (the caller's probe pings through its relay every few seconds, so its own never is). That is also the limit of it: someone who knows the port and can forge source addresses keeps all 12 busy with about a dozen datagrams a minute, and while they are, a caller whose address is not pinned (one behind NAT) cannot start a flow through that relay. Its flow already open goes on, and its probe tries the next relay. A caller at a fixed address is pinned by the relay table, so forged sources are dropped before socat sees them. A host whose socat is older than 1.7.4 has no `max-children`, and the step refuses it. It turns on no IP forwarding: socat receives the datagrams as a local program and sends them again, and holds no key, so it can neither read nor change what it passes on;
- opens each port in `storageforge-fwrules` (`allow udp PORT input`), and loads the table `inet storageforge_relay`: per port, datagrams from any address other than the caller's are dropped where the caller has a fixed address (not behind NAT), then each source is held to 25000 datagrams a second (burst 5000) in a meter, then the port as a whole to 50000 a second (burst 10000), and the drops are counted (`relay_dropped`). The table accepts nothing itself; it only drops before the input chain that opens the port;
- always runs under the rollback timer (10 minutes by default): the units, the ports and the table go back unless you confirm, as the storage network's own rules do. A plan without the timer is refused, and the step is refused for an Ansible export. Taking the role away plans the step with `absent`, which stops the units, closes the ports and removes the table, under the timer too.

Each run says which ports run there, and the controller keeps that: the next plans do not plan the step again while it holds, and only a port its relay said runs goes into the signed paths.

**The signed paths.** Signing the directory (**Sign** on the network page) adds a `paths` section to it: for each pair with a relay in place, its caller and callee, whether the controller has it relayed now, the callee's direct endpoint, and its relays with their endpoints and ports, the primary first. A directory with paths is signed with Ed25519 and ML-DSA-87, and a directory with paths whose ML-DSA-87 signature is missing or does not verify is refused (`verify_directory`), even where Ed25519 alone would be taken. A member writes the pairs it is the caller of to `/var/lib/storageforge/sfnet-steer.conf`, only after checking the ML-DSA-87 signature. A roaming member's pull timer does so when it takes the directory. Every other member gets it from the `sfnet-directory` step: the network plan adds one on a caller whose probe (by its last reading) steers by older paths than the directory signed last, and the step writes the directory and the steer file the controller made for that member from the same signed payload, after checking that payload's signatures there. A member whose openssl cannot check ML-DSA-87 (older than 3.5) keeps the steer file it had and steers by no new paths; the Paths tab lists it among the problems. The paths reach the members only when the directory is signed again, which takes the vault: sign it again after a plan has put relays in place.

**Switching.** With a steer file, the member's probe steers (`mode steer` in `/etc/storageforge/path.conf`): when its direct path to a peer is down (3 unanswered pings with no bytes in, about 6 seconds), it points the peer's endpoint at the first relay, then the next if that one does not answer, and when every relay fails it rests on its backoff (60, 120, 300 then 900 seconds) instead of flapping. It tries the direct path again on the backoff, even where the callee never answered a ping, and goes back when the trial answers; for 180 seconds after, a failure of the direct path moves the next return one step further on the backoff. A trial counts only while the peer is still at its direct endpoint: the callee's packets that still come through the relay move WireGuard back there by itself, and a ping that went that way says nothing of the direct path. For the same reason the probe points a pair it has direct back at the direct endpoint whenever WireGuard has moved it, so the callee hears from the direct address and follows. The callee does nothing: WireGuard follows the caller to the relay's address by itself. The probe reads the steer file each round, so a newer one takes effect within 2 seconds. It names only relays whose port, unit and firewall rules are in place, from the same allocations the relay's step was planned from.

**Both ends leave a relayed endpoint alone.** The network plan's `wg-peer` step now also sets back a peer whose endpoint has drifted from the one the network says, but not when the endpoint is a relay of that pair: on the caller its relay's address and port, on the callee its relay's address at any port (socat sends from a port of its own). A member's pull timer does the same, so the callee pulling the directory while relayed never sends the pair back to the direct address that is down. A relay in the callee's failure domain forwards across their LAN, so the callee sees the caller come from the relay's LAN address, which the network does not record: the signed paths mark such a relay `near`, and for that pair the callee's plan and pull leave any address the internet does not route alone. A peer the last reading shows a handshake with in the 3 minutes before it was taken is not set back either: a peer with two uplinks, one routed by policy or one behind a port forward answers from another address than the one it is called at, and its tunnel works there. The pull script leaves a relayed endpoint alone only from paths whose ML-DSA-87 signature it checked. A peer behind NAT, or with a name for an endpoint, is never set back. Which peers a member trusts for which addresses is never changed by a relay, and `route()` (how the controller reaches a host over the network) reads the same while a pair is relayed.

**The drill.** An `sfnet-path-drill` step (in a plan of your own, on a member that steers) holds each pair it steers on each of its paths in turn, direct first, for up to 30 seconds, pings the peer over it, and gives the pair back to the probe. It reports for each pair whether two independent paths work: the direct path and a relay, or two relays in different failure domains (`PATH-DRILL KEY two`), and fails the step for a pair that has fewer. It needs the probe running and a steer file.

**Limits.** Re-ranking reaches the members only when the directory is signed again, and a member without OpenSSL 3.5 steers by no paths. A relay forwards one hop, never to another relay. The relays' data path was tested in containers (`tests/test_sfnet_ring_docker.py`, with `STORAGEFORGE_TEST_RING_DOCKER=1`), not on real hosts or in the KVM lab; the containers have no systemd, so the relay ran as the unit's `socat` command under the same limits by Docker's (no capability, read-only, 16 tasks, 32 MiB, a user of no account).
### Operator devices: people's laptops and phones

A person's laptop or phone can join the network for administration, and for nothing else: it reaches the members' SSH and administration panels, and no other port and no other machine. Owner and admin accounts enrol a device (permission `sfnet.devices`, which the operator role does not have); each change and each profile takes a fresh second factor, and a touch on a hardware key where the account has one.

Built, not lab-tested: tested in containers (below), not on real hosts or phones.

**Two paths through two access hubs.** A device is not a member. It gets two addresses from the operator slice, the top /26 of the network's range (`10.203.15.192/26` in a `10.203.0.0/20`), which is never given to a member; a range smaller than a /24 has no slice and no devices. One address is homed to **hub A**, by default the member the controller runs on, and one to **hub B**, a member you pick. So each device has two fixed profiles, **path A** and **path B**: if hub A is down, switch the device to the profile of path B, by hand or with the WireGuard app's on-demand rules. Nothing switches inside one profile. An access hub is an active member that is a scanned host with an address the device can call; in the hub topology it is one of the hubs. The controller's link cannot be one, because it does not forward. A member that is a device's access hub cannot leave the network until the device is revoked and enrolled again through another hub.

- Each hub has the device as a peer for that path's address only. Every other member trusts hub A's peer for the addresses homed to A as well as its own, and hub B's for B's; a hub never carries the other path's. This is the one place a peer is trusted for more than its own address, and the crypto inventory lists it per hub. A spoke of the hub topology, which trusts both hubs for the whole range, also has each path's address on its own hub's peer, so its replies go back the way the path came.
- The hubs forward. What they forward is the storage network table's: its forward chain lets the addresses homed there through to the members' administration ports (and each member's own SSH port to that member alone), and their replies back, clamps TCP's maximum segment size to 1300 both ways, and drops anything else from or to the operator slice. In the mesh topology it also drops every other packet between two members, which a member has no reason to forward. The counters are on the Traffic tab (`sfnet-fwd-operator`, `-reply`, `-drop`, `sfnet-fwd-mesh-drop`).
- Each member lets the devices' addresses in on the administration ports, as one of the rules the network needs for itself (`sfnet-self-operators`). The ports are 22, 80, 443, 3128 (Proxmox SPICE), 8006 (Proxmox VE), 8007 (Backup Server), 8443, 9090 (Cockpit), 9443 (Portainer) and 10000 (Webmin), and each member's own SSH port.
- Another member is not an operator: without a rule of yours it does not reach those ports over `sf0`.

**Keys.** The key pair is made on the device by default: run `wg genkey | tee key | wg pubkey` there, or let the WireGuard app make one, and paste the public key. **Make the key here instead** has the controller make it and keep the private half in the vault for the profiles; that is a classical exception the crypto inventory records for that device. Each path is a pair of its own (the device and that hub) with its own preshared key, made in the vault by the plan like every pair's, released only for the hub's `wg-peer` step and the device's profile.

**The plan.** **Save the device plan** (`POST /api/sfnet/devices/plan` or `storageforge-index operator-device plan --rollback N`) saves one change plan: first an `sfnet-rules` step, with the rollback timer you give (1 to 9999 minutes), on each access hub, on each hub a revoked device had, and on every other member whose table is already loaded; then the network's own steps, which put the device on its hubs and the paths' addresses on every member's hub peers. Only this plan puts a device on its hubs: the storage network's own plan, and the setup a share deploy runs, keep the paths already placed and add none.

- A member whose table is loaded gets it whole. An access hub that has none gets the operator device rules alone: the same forward chain, and on `sf0` the administration ports from the devices, a drop of the rest of the operator slice, and everything else let in as before. No member is given the default deny by this plan: that is the storage network rules plan's to do.
- On an access hub in the mesh topology the same step turns forwarding on (`net.ipv4.ip_forward`, in a drop-in of its own) and, once no device is homed there, back to what it was. A hub of the hub topology forwards already (`wg-forward`).
- Every change is undone by the `sf-fw-rollback` timer unless the run is confirmed, and so is a reboot before the confirm. On an access hub the way back also shuts the operator slice out on `sf0`, in and through (table `storageforge_sfnet_guard`, which boot loads again), and turns forwarding back: a table that goes back to one from before the devices never leaves a device let through with nothing to stop it. Taking the storage network rules off an access hub does the same. The next load of a table that knows the devices takes the guard away.

**Profiles.** Once the plan has run, **Profile A** and **Profile B** on the network page (`POST /api/sfnet/devices/<id>/profile` with `{"side": "a"}`, or `storageforge-index operator-device profile <id> a`) give that path's wg-quick file and its QR code, with the pair's preshared key in it, after a fresh second factor. Only the person the device was enrolled for gets it in the web UI. The page shows it once and keeps nothing of it, and each download is in the audit log. The file routes the network's range through the hub and nothing else, keeps the path open every 25 seconds, and lists the members and their addresses as comments. For a key made on the device its `PrivateKey` line is for you to fill in. After the preshared key changes (a new key for the pair), download the profile again: until then the device's end shows as not holding the key.

After the hub's key changes (a rotation), the profile names a key the hub no longer answers to: the inventory says so, and that path's profile has to be downloaded again.

**Whose device.** A device is enrolled for an account that holds `sfnet.devices` (owner or admin), and only that account downloads its profiles. While the account is turned off, or its role no longer holds the permission, the device is not in use: the next device plan takes it off its hubs, the list and the inventory say why, and it is back with the account. Removing the account revokes its devices.

**Revoke** takes the device off both hubs and its addresses out of every table at the next device plan, and removes a key made here from the vault. Its addresses and key stay on record and are never given to another device; no two devices share an address or a key, and two enrolments at the same moment get different addresses.

The API:

- `GET /api/sfnet/devices` (`security.view`): the slice, the ports, and each device with its two paths: hub, address, the handshake that hub last read, and whether the profile with the current key was given out. Never a key.
- `POST /api/sfnet/devices` with `{name, hub_b, hub_a?, public_key | make_key: true, username?}`, `POST /api/sfnet/devices/<id>/revoke`, `POST /api/sfnet/devices/<id>/profile`, `POST /api/sfnet/devices/plan` with `{rollback}`: `sfnet.devices`, a fresh second factor, audited (`sfnet.device.*`).

Tested with unit tests (the slice and its addresses, the peers and per-hub addresses, the table text, the operator rule, the plan's steps and rollback, the profile and its key, the inventory rows, the accounts, the permissions and the second factor), `nft` reading every member's table in check mode and loading a hub's, the `sfnet-rules` step on an access hub with the real `nft` and `sysctl` of a network namespace (load, the timer's way back, a reboot before the confirm), and Docker: two hubs, a member with a dummy SSH server on 22 and a dummy panel on 8006, another member, and a laptop running stock `wg-quick` with the profile of path A. It reaches 22 and 8006 through hub A and not another port; the other member's try at 8006 over `sf0` is dropped while its ping goes through; hub A is killed, the laptop switches to the profile of path B, and 22 and 8006 answer through hub B. The same with the two hubs of the hub topology: both paths reach both spokes.

### Lockdown: administration only over the storage network

The lockdown makes a member's SSH and administration panels answer only over the storage network. It comes in stages, and this version builds the first: **observe**, and the way back, **off**. Enforce, which cuts the other paths, comes with a later version and is refused everywhere until then: by the plan, by the plan check and by the step on the host. Built, not lab-tested.

**Which ports.** The ones the host's last reading shows an administration panel on: SSH (the host's SSH port and every port `sshd` listens on), Proxmox VE (8006) and its SPICE proxy (3128), Proxmox Backup Server (8007), Proxmox Datacenter Manager (8443), Cockpit (9090), Webmin (10000), TrueNAS, Unraid, Portainer (9443) and the agent receiver, plus any you add. A listener the reading does not recognise is never added, and data ports (shares, cluster traffic) are never among them.

**Observe.** The **Lockdown** tab of the storage network saves a plan with two steps per host. First an `sfnet-rules` step loads the storage network rules again with the admin rule (`sfnet-self-admin`): the controller and the operator devices may reach the locked ports over `sf0`, where until then the rules let the controller in on SSH only. Then a `mgmt-lockdown` step, which refuses unless that rule is loaded on the host. The step loads the table `inet storageforge_lockdown` (an input chain at priority -145, between `storageforge-fwrules`' own and the storage network's default deny) through `storageforge-fwrules`, under a rollback unit of its own, `sf-lock-rollback`, with the timer you give. A reboot before the confirm takes it back, and a confirmed table comes back at boot. In observe the table drops nothing. It lets loopback, established traffic and `sf0` through, then each exemption, then logs each new connection to a locked port with the prefix `sf-lockdown ` (at most 2 lines a minute from one source, kept in a set of 4096 sources for 10 minutes, and 10 a minute from all of them) and counts each per port. The scan's reading takes the counters and the last 24 hours of the kernel's log (`journalctl -k`), and from the host's collected logs only lines the journal says the kernel wrote (no process, no user; not netconsole's, which comes over UDP): a login name tried over SSH can hold the words `sf-lockdown IN=` too. The time a host confirms observe is kept, and its mode changes only then: a plan saved and never deployed changes nothing. The tab shows **who would have been cut**, per source and port, each source named: the controller, a cluster peer, a tailnet source (by its interface), another scanned host, or unknown. The time a host first confirmed observe is kept: enforce will ask for 24 hours of it, or a typed acknowledgement.

**Exemptions.** A source that must keep reaching a port is exempted, with a reason, by address (`CIDR`) or by interface. A tailnet is exempted by its interface (`iifname "tailscale0" return`), never by the range `100.64.0.0/10`, which an ISP's carrier-grade NAT uses too: a `/0` and any range of it wider than one address are refused. Interface names are checked whole (letters, digits, `_`, `.`, `-`, up to 15 characters, no wildcard), and `lo` is refused. Only a tunnel interface (`link/none`: a tailnet, WireGuard, tun) is exempted by name, never the one with the default route nor one on the controller's own LAN: the controller refuses it from the host's reading, and the step refuses it again on the host.

**What depends on the ports.** Before you plan, the controller lists what reaches the host's administration ports today from outside the storage network, each with a fix for you to review: the Proxmox cluster peers from `corosync.conf` (an exemption of each peer's address for 22 and 8006), a tailnet interface on the host (an interface exemption), move steps that log in over LAN SSH (pointed at the storage network, `peer_via: sfnet`, taken at the next deploy of the move plan: the job tries the storage network address first and the host's own address after it, until a later enforce takes the second away; a peer that is no member is a warning of the plan check, and the job reaches it at its own address), API connections to the host (pointed at its storage network address, with the pinned certificate checked there, and later accepted there too, and the name the connection is made with, its SNI and `Host`, unchanged; the crypto inventory records the address in use), and the sources observe has seen. Nothing is changed until you apply a fix, which asks for the second factor again and is in the audit log.

**Preconditions.** Each is a refusal of the plan, a critical item of its plan check, and, where the host can tell, a refusal of the step's script: the controller and the host are active members, the host's SSH key is pinned, the controller has a route to it over the storage network now, `nft` is installed and the storage network rules (default deny) are loaded, every pair of the host has a proven preshared key, a path drill proved two independent paths with the controller in the last 24 hours (or the typed acknowledgement "`<host> has one path`"), every locked port answers over the storage network, an operator device had a handshake in the last 10 minutes, `storageforge-fwrules` is v2 or later and its lockdown unit is not armed, there is a break-glass record (a hypervisor or BMC console, the machine itself, or a LAN address exempted for SSH), and the controller's own LAN address is known and not exempted. Fewer than two accounts that may administer security, and dependants not yet reviewed, are warnings. A batch never holds the machine the controller runs on with other hosts, nor two hosts that are each other's only relay, access hub or console; guests go before the hypervisor their console goes through.

**The admin rule.** On a host whose lockdown is on, the storage network rules let the controller's addresses and the operator devices' addresses in on the locked ports (`sfnet-self-admin`), so administration over `sf0` does not depend on a rule of yours.

**Off.** **Take the lockdown off** saves a plan that removes the table on each host, in reverse order, under the same rollback unit.

The API: `GET /api/lockdown` (`security.view`) gives each member's lockdown, what its reading shows and who it would cut; `GET /api/lockdown/<host>/preflight` (`security.view`) runs the preconditions, which try each locked port over the storage network and change nothing. `POST /api/lockdown/<host>`, `/<host>/ack`, `/<host>/fix`, `/api/lockdown/plan` and `/api/lockdown/settings` take `security.manage`, a fresh password and second factor, and are audited (`lockdown.*`), refusals included; a plan takes `plans.edit` too, a move fix `plans.edit` and only for a step of that host, and an API connection fix `keys.manage`. The preflight probes each port at most once a minute, whoever asks. A `mgmt-lockdown` step, and the `lockports` of an `sfnet-rules` step, are saved only by the lockdown's plan: the Changes page and the CLI refuse them, and so does an edit of the saved plan. The step cannot be exported to Ansible.

Tested with unit tests (each precondition alone, the order rules, the dependants and their fixes, the table text and its parser, the would-cut reading, the plan and its check, the routes, their rights and audit, the tab in Chromium, an API connection pointed at a TLS server that checks the name it is asked for), and the step with `storageforge-fwrules` and the real `nft` of a network namespace: TCP SYNs injected and counted per port, the timer's way back, a reboot before the confirm, the confirm, the load at boot, and off. Not run on a real host or in the KVM lab; the kernel log is read from lines written as the kernel writes them, not from a namespace's.

## Designs

A design is what should be there: hosts, bridges, VLANs, containers, VMs and rules. **Compare** lists what is missing, what differs, and what is there that it does not name, against what scans found. What has not been read is **not known**, and is not counted as missing. **Stage what is missing** turns the gap into a plan.

Exports go one way: nothing is read back from a script. Bash and Ansible come from that plan. Terraform (`kreuzwerker/docker`, `dmacvicar/libvirt`) and Puppet (`puppetlabs-docker`, `puppetlabs-firewall`) are for your own pipeline, and StorageForge never runs them.

## On the map

- **The look is Topology's:** a dot grid, each host a dashed frame with its name on a ruled heading, each interface, network, port, workload or mount a row with its kind in letters at the left end. The tag's colour only repeats the family (network, service, workload, storage): who can reach a port is still the row's own colour and the word at its right end. The legend is shut until you open it.
- **Modes:** Network, Flow, Workloads, Storage only, Security, Custom. They are presets of the layers (Storage, Network, Services, Firewall, Workloads, Access, Placed by hand), which can also be stacked by hand; doing so makes the mode Custom.
- **Grouping:** by host, subnet or runtime. Double-click a frame to shut it. Far out, frames stay and their rows go.
- **Saved views** keep layers, filter, grouping and where you dragged things.
- **Timeline:** go back to an earlier reading. Storage is not kept: it shows the other layers as they stood.
- **Security mode** shows who can reach what, holds and decoys on mounts, and workloads no hold or decoy reaches. It warns when an armed sentinel could cut off a gateway, DNS server or hypervisor that is not on the exempt list.
- **Exports:** JSON, Mermaid, DOT, SVG, draw.io, Obsidian canvas, PNG, and PDF through the browser's print. Redacting them hides addresses, host names and MACs, and each export is audited.
- **Links:** `/#/map/details?mode=security`, or `/#/map/details?layers=network,firewall`; the older `/#view=map&layers=network,firewall&mode=security` works too.

Firewall rules and exposure say how to get in, so they need `security.view`. The map itself needs `map.view`.

## Not built

The roadmap goes further than this.

- For private networks and access proxies: an alert when an OpenVPN certificate or CRL is about to end (the map says it, nothing notifies), OpenVPN client profiles, a public Pomerium route in the exposure engine, Teleport's applications, databases and session recordings, and making Teleport or Boundary targets from the host inventory.
- Deploying a stack, an LXC instance or a catalog tool from the map, or a VM from an ISO or cloud image. Those are in the [roadmap](../roadmap.md).
- From the map: moving, cloning or resizing a VM, restricting a service's bind address, putting a listener behind a proxy, rotating a peer's key.
- Reading a firewalld rich rule beyond family, source, destination, service, port, protocol, masquerade and the verdict. Rules with other clauses (`forward-port`, `icmp-type`, `mark`, `limit`) stay unmodelled, which gives **Unknown**.
- Changing what another file of the host's network says: the network steps write files of their own.
- Custom icons and colour rules.

### Built since, not lab-tested

These were built for 0.6.0 and have unit tests, but have not met a real device or fleet.

- **Layouts and exports:** the map has Grid, Force and Rack layouts, and its **Export** menu includes NetBox and Grafana files next to JSON, Mermaid, DOT, SVG, draw.io and the Obsidian canvas.
- **Readings:** `lldpctl` neighbours on Linux hosts, read-only SNMP v2c and v3 (`snmp.py`), and Linux interface byte counters between scans (`traffic.py`), with alerts for the network scanner and the counters.
- **Quarantine:** `bridge`-family fencing and `place-before` rule positioning, so a quarantine can reach bridged VMs. Whether it does has not been measured on a real bridge.
- **Dashboards:** map tiles on the custom dashboard.

## What has been tested, and how

| How | Covers |
| :--- | :--- |
| `tests/test_infra.py` | Real `ip` and `ss`, real `nft` and `iptables` in a throwaway network namespace, real Docker |
| `tests/test_platform_more.py` | The firewall writer against the real kernel, reach, what-if and designs |
| `tests/test_browser_smoke.py` | The panels and the map's modes in Chromium under the real CSP |
| `tests/test_tunnels.py`, `tests/test_tunnel_exposure.py` | What each tunnel's configuration publishes, with no credential in what comes back; a loopback or firewalled listener a tunnel publishes shown as public; the two tunnel steps against stand-ins for `cloudflared` and `newt`, since neither is installed where the tests run |
| `tests/test_overlay_readers.py`, `tests/test_accessproxies.py`, `tests/test_connections.py` | Each reader on a sample of the tool's own output, saying where the sample comes from; Nebula against the real `nebula-cert`, the OpenVPN CA against one the real `openssl` made; the collector's own lines run in bash against stand-in tools, with no credential and no person's name in what they print; the rule that cuts a configuration file gives the same text in awk on the host and in Python on the server; no reader raises on anything; the map built from the readings |
| `tests/test_network_steps.py`, `tests/test_netconfig.py` | The bond, address, route and DHCP steps in bash against stand-ins for `ip`, `netplan`, `nmcli`, `networkctl` and `ifup` that keep their state in files: what each system is given, a second run finding its own work, the way back the rollback timer runs, and the real `storageforge-fwrules` journal undoing a bond. The readers of netplan, networkd, NetworkManager and ifupdown on samples of each format, damaged at random, and the map built from them |
| `tests/test_fwrules_v2.py` | `storageforge-fwrules` version 2 with the real `nft` in a network namespace, a fresh namespace standing for a reboot: an unconfirmed change undone by `boot`, a confirmed one kept, an `sf-fw-rollback` and an `sf-lock-rollback` change in one window undone apart, a network step's line left to `boot-late`, a failed line kept and reported, `confirm` with nothing left to confirm, a stale marker written anew, a plan's v1-style calls, `lock-off` and its marker, `confirm-check`, and the reading of a v2, a v1 and no program. Echo requests from a noisy and a quiet source, the quiet one's all let in. Frames injected from `sf0` towards `sfe-*` and back, counted and dropped by the forward chain while others are forwarded. The same in an Alpine container that Docker really restarts (skipped where Docker or the image is not at hand) |
| `tests/test_overlay_steps.py` | The `netbird`, `zerotier` and `openziti` steps against stand-ins on a PATH of their own, since none of the three is installed where the tests run. Nebula against the real thing: certificates made here are accepted by the real `nebula-cert` 1.12.0 and read back the same, `nebula -test` accepts the configurations, and two real Nebula nodes in network namespaces reach each other with them until one certificate is revoked. `vault headscale-key` against a stand-in for `headscale` |
| [KVM lab](kvm-lab.md) tier 10 | What scans read against each VM. A capture on the VM during a scan: the only connection is SSH |
| KVM lab tier 11 | Rules on ufw, nftables and firewalld judged by real connections between VMs, a published port's fix, a fence across a reboot, the timer undoing a firewall rule and a bridge that each cut SSH, VLANs on networkd and NetworkManager across a reboot, the reach table against real connections, the overlay against the next reading, a half-deployed design, WireGuard confirmed by key, and a placeholder promoted to a host |

**Not tested:** the 0.6.0 map extras above (SNMP, LLDP, counters, NetBox and Grafana files, bridge fencing). Terraform and Puppet have not applied the exports: those are checked for structure and for values held as data. Incus, LXC, Proxmox guests, Tailscale, proxy routes and identity providers have parsers and unit tests, and have not met a real host in the lab. libvirt has been read in the lab, with a guest defined and not booted. No generated VM has been booted. Whether a `bridge`-family quarantine reaches a bridged VM has not been measured, and the page says a bridged VM is outside host rules where no bridge fence is in place: the lab shows a quarantine without one does not stop a published container port.


### Saved storage designs after upgrade

Schema 74 copies each saved blueprint into its host’s storage section. The planner, CLI imports, shares and graph read that section. The original blueprint and its import time remain available through the read-only `blueprints` view. Essentials backups include the original and current data. Restoring a backup created before this migration upgrades its saved blueprints on startup.
