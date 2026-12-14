# Network devices

StorageForge reads routers, switches and firewalls and can change them, with a timer on the device that undoes the change if StorageForge loses it. A device shows up on the [map](infrastructure-map.md), in path queries and in exposure, like any host.

## What has been tested on what

| Platform | How it's read | Tested on |
| :--- | :--- | :--- |
| MikroTik RouterOS 7 | SSH, one command at a time | **KVM lab**, a real CHR 7.25 |
| MikroTik RouterOS 6, or 7 before 7.13 | The same, in the older `print terse` | Unit tests only, against its format |
| OpenWrt | SSH and a POSIX shell: `ubus`, `uci`, `nft` | **KVM lab**, a real 25.12 |
| OPNsense | SSH and a POSIX shell: `config.xml`, `pfctl` | **KVM lab**, a real 26.7: read, a change kept, and the firewall putting itself back after being cut off |
| pfSense | The same adapter as OPNsense | Unit tests only, against its format. Its image needs an account to download, so it is not in the lab. **It has not met a real pfSense: check what it reports before you rely on it** |
| Cisco IOS, IOS-XE | SSH terminal or Telnet, `show` commands | Unit tests only. There's no free image. **It has never met a real device: check what it reports before you rely on it** |
| Anything that answers SNMP | `snmpwalk`, read-only: system, interfaces, addresses, ARP and LLDP neighbours | Unit tests only, against `snmpwalk`'s output and a stand-in for it. Nothing is ever written over SNMP, and firewall rules aren't read |

A real device of an untested kind may well behave differently. Start with one you can reach by another route.

## The management planner

`/manage` lists every host and device, and is where a change is written. See [the roadmap](../archive/roadmaps/management-planner-roadmap.md) for why it's separate from the [storage planner](planner.md). It's linked from **Manage** in the top bar.

## Adding a device

1. **Give it an account.** Reading needs far less than changing, so make two where the device can:

   ```routeros
   /user/group/add name=sf-read policy=ssh,read,test,!local,!telnet,!ftp,!reboot,!write,!policy,!winbox,!password,!web,!sniff,!sensitive,!api,!romon,!rest-api
   /user/add name=scan group=sf-read
   ```

2. **Bind keys** in **Keys**, as for a host: one to its address with the `scan` action, and one with `deploy` for an account that can change it. OpenWrt's firewall and `ubus` need root, so both are root there. pfSense and OPNsense need root as well, for `pf`, the listeners and any change. An OPNsense account in `admins` that isn't root can read `config.xml`, which holds every rule and every password hash, but not `pf` or other accounts' listeners, and can change nothing: a reading through one says its listeners could not be read.
3. **Add it** under **Devices**, with its name, address and system.
4. **Read now.** After that it's read every hour, or every 5 minutes with traffic monitoring on.

**Which interface is the WAN** decides what counts as exposed to the internet. StorageForge takes what you say when adding the device, then what the device says (a zone that masquerades, on OpenWrt), then wherever its default route goes.

### With a password

Telnet has no keys, and some old gear has none either. Store the password as a credential, under **Devices**, **Stored device credentials**, with `POST /api/devices/credentials`, or with `storageforge-index vault credential-add NAME --username U` and the password on stdin ([CLI](cli-reference.md)). It's sealed in the vault like a key, and nothing returns it. Storing under the same name again replaces the credential, which is how a password changes. Then name the credential when adding the device. Storing and removing one takes `devices.manage`, like adding a device; the list takes `devices.view`, and shows names, user names and when each was stored, never a password, nor whether an enable password is set, since that's sealed with it.

Plan steps' secrets and API connections' tokens live in the same part of the vault, but they aren't device credentials: the list leaves them out, and a name one of them holds is refused with a 400 when storing a credential, removing one through `DELETE /api/devices/credentials/<name>`, or naming it as a device's credential. Remove them under Keys.

RouterOS refuses a password for an account that has an SSH key, so use an account with none, or a key and no credential.

Before a password goes over SSH, someone has to compare the device's host key: `POST /api/devices/<name>/hostkey`. Telnet has no way to prove who answered, and **Fleet** warns about any device managed over it, because everything including the password crosses the network in the clear.

### Key exchange

StorageForge reaches a device over SSH with post-quantum key exchange only, as it does a host ([Post-quantum key exchange](security.md#post-quantum-key-exchange)). Many routers and switches don't offer it yet (RouterOS and Cisco IOS answer with classical key exchange only, and so do Dropbear before 2024.84 and OpenSSH before 9.0 on OpenWrt, pfSense or OPNsense; **Check now** says which), so under the default `strict` policy **a device without post-quantum key exchange needs an exception** before it can be read or changed. Until then each read fails with *offers no post-quantum key exchange (offer: …)*. A device's card under **Devices** shows its key exchange line with **Check now**, which reads what it offers without logging in, and **Grant exception**, which asks for the reason and how many days (blank: until removed). With an exception, StorageForge offers post-quantum first and classical after it, and a device added as *legacy* also gets the old SHA-1 groups; without one, never. `storageforge-index crypto exceptions add NAME --device --reason TEXT` does the same from the shell. Telnet and SNMP are not SSH and have no key exchange line.

### Over SNMP

A switch, access point, printer or PDU with no SSH can be added with the system **SNMP (read-only)**, on port 161 unless you say otherwise. StorageForge runs `snmpwalk`, which the Docker image ships; on a server installed without Docker, install your distribution's net-snmp tools (`snmp` on Debian and Ubuntu, `net-snmp-utils` on Fedora). Without it, a read fails with `snmpwalk is not installed on this server`.

What it's read with is a stored credential:

| Credential | Read as |
| :--- | :--- |
| None | SNMPv2c, community `public` |
| No user name, the community as the password | SNMPv2c with that community |
| A user name and a password | SNMPv3 `authNoPriv`: the password is the auth passphrase |
| A user name, a password and an enable password | SNMPv3 `authPriv`: the password is the auth passphrase, the enable password the privacy one |

The device's own **Read as** names the SNMPv3 user before the credential's, as it names the login of a device read over SSH. So one credential holding a community can't be shared with a device that has **Read as** set: that device is read over SNMPv3.

SNMPv3 agents are set to one auth and one privacy protocol, and the device says which, as **SNMPv3 auth** and **SNMPv3 privacy** when adding it (`snmp_auth` and `snmp_priv` through `POST /api/devices`). They aren't secrets, so they're kept with the device, not in the vault. Left out, they're SHA and AES.

| | Takes |
| :--- | :--- |
| Auth | `MD5`, `SHA`, `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512` |
| Privacy | `DES`, `AES`, `AES-192`, `AES-256`, `AES-192C`, `AES-256C` |

`AES-192C` and `AES-256C` are Cisco's way of making the longer AES keys; a Cisco agent set to AES-256 wants `AES-256C`.

## The network language

One syntax for every target: RouterOS's. Under **Compose**, it shows what you wrote as the machine's own syntax as you type. It covers bridges, VLANs, bonds, addresses, routes, DNS, DHCP, WireGuard, filter rules, NAT and address lists.

```routeros
/ip firewall filter add chain=forward in-interface=ether3 out-interface=ether4 protocol=tcp dst-port=80 action=accept comment="LAN to web"
/ip firewall nat add chain=dstnat in-interface=ether2 protocol=tcp dst-port=443 action=dst-nat to-addresses=10.77.20.80 to-ports=443
```

| Target | Takes |
| :--- | :--- |
| RouterOS | Everything, as written |
| nftables | Firewall, with address lists as sets, in its own table |
| iptables | Firewall, for `iptables-restore --noflush`. Address lists need an ipset first, so they're listed as left out |
| firewalld | What comes in, through rich rules, forward ports and masquerade |
| ufw | Rules with a verdict, addresses and a port. No NAT |
| OpenWrt | Firewall by zone, network and DHCP, through `uci` |
| pfSense | Filter, port forwards, aliases, VLANs, routes and DNS, as `config.xml` sections |
| Cisco | ACLs on interfaces, static NAT, routes, addresses, VLANs and DHCP pools |
| networkd, NetworkManager | Bridges, VLANs, bonds, addresses and more. Firewall goes through a firewall target |

Anything a target can't express is **listed, not dropped**, and a device won't apply it. **Load what it runs** does the reverse: whatever a machine runs, in this syntax. That's for reading, and a rule that couldn't be fully followed says so in a comment.

RouterOS appends. A rule added below a chain's final `drop` never matches, on the router or in a what-if, which shows you that rather than what you meant.

A what-if puts each new rule on the chain the machine really walks for that hook, the same way for a device's report and for the planner: the base chain of an nftables, OpenWrt or Cisco firewall, or ufw's or firewalld's own rules for what comes in to a host that runs one. A rule with no chain to land in is left out, and the what-if says so.

Values are checked against a pattern for their kind before anything else sees them, because they become shell lines, XML and device commands.

## Paths and exposure

The [path query](infrastructure-map.md) now walks router by router: each router's own routes say where next, and each one's forward rules decide. It names the rule that stops it, and goes through a port forward to where it lands. A router that hasn't been read is a blind spot, and can only make the answer less certain.

**Exposure** counts forwards. A listener on a LAN host that a router forwards to from its WAN shows as reachable from any address, naming the router and the forward. A forward the router's own rules drop exposes nothing.

## Changing a device

Under **Compose**, on a device: **Report**, then **Apply**.

1. The report saves exactly what will happen, and works out whether it blocks the SSH StorageForge comes in on.
2. The apply needs your password again. **The way back goes on the device first:**

   | Platform | The way back |
   | :--- | :--- |
   | RouterOS | A backup, and a scheduler that loads it when the time is up, which reboots the router |
   | OpenWrt | A copy of `/etc/config`, and a background shell that restores it and reloads |
   | pfSense, OPNsense | A copy of `config.xml`, and a background shell that restores it and reloads the filter |
   | Cisco | `configure terminal revert timer` |

3. StorageForge connects again from scratch. If the device answers, the change is kept and the timer is removed. If not, it waits and watches the device come back.

**A key the change carries never goes on the controller's command lines.** A WireGuard `private-key`, and a `preshared-key=vault:<name>` put back from the vault at apply, travel inside the SSH connection only. Whatever runs on the controller can read the command line of every process there (`/proc/<pid>/cmdline`, `ps`), and so can anyone who can see the container's processes from the Docker host, so nothing a device is sent is ever a word of `ssh`'s command line:

| Platform | How each command reaches it |
| :--- | :--- |
| RouterOS | Each line is the `RemoteCommand` of an ssh_config file that `ssh` reads with `-F`: mode 0600 in a private folder of its own, removed as soon as the line has run. RouterOS runs the command the SSH exec request carries, byte for byte. A line whose quotes do not pair, or that is only the word `none` (which ssh reads as no command), is refused before it is sent |
| OpenWrt, pfSense, OPNsense | The whole script goes on `ssh`'s standard input to `sh -s`, so it is not on the command line of the device's shell either. The shell reads it whole before running any of it, as `sh -c` did, and a command in it that reads its input gets nothing. On OpenWrt the script sets each option that holds a key (a WireGuard interface's `private_key`, a peer's `preshared_key`) through `uci batch`, which reads it from a heredoc in the script, quoted so the shell expands nothing in it: the key is not in the command line of any process on the router either. The script reads each of those options back and stops, with nothing committed, unless it holds the value just set: an option that is merely there could be the old key of an interface that had one. The comparison is done by the shell itself, so the key is in no command line then either. A value that is not a 32-byte WireGuard key, as `wg genkey` and `wg genpsk` print them (44 characters of base64 ending in `=`, the character before it one of `A E I M Q U Y c g k o s w 0 4 8`), is refused before anything is sent (for RouterOS and networkd it is passed on as written, and the device judges it). For a `preshared-key=vault:<name>` the refusal names the vault secret, which is not recorded as sent: name a key the network workbench's **New WireGuard Peer** made instead. The other settings are set with `uci set` as before. pfSense and OPNsense take no WireGuard settings from a change (the check lists them as not written to `config.xml`), and their new `config.xml` goes through the shell's own `printf`, which starts no process |
| Cisco, and any device on the terminal or Telnet transport | Each line is typed into the session (over Telnet, in the clear, as everything else there) |

The same holds for everything else sent to these devices, readings included. A refused line is still reported, with its keys hidden, and the change's stored output never holds them.

**On OPNsense 26 and later, a rule added this way comes last.** OPNsense loads its anti-lockout rule first, then the rules its own pages make, then the older `<filter>` section, which is where the language writes. Every one of them is `quick`, so a rule added here can't override a rule made in OPNsense's pages that matches the same traffic. Aliases go into OPNsense's own alias list, and work from either place.

Tick **I will confirm it myself** to look around first. The timer is 60 seconds to an hour, and defaults to 3 minutes. A RouterOS rollback reboots the router, so allow for that.

**A Linux host** doesn't go this way. What the language says becomes plan steps in **Changes**, with their checks, signed deploy and rollback timer. A statement becomes the steps that say all of it, or none: one that says more than its step can (a NAT rule with `out-interface` in `dstnat`, a route with `routing-table=vpn`, a `dhcp-client` with `add-default-route=no`, a bridge with VLAN filtering, a `!` match) is not staged in part. It is listed as not staged, with the reason, and so is anything on an interface that was left out.

| Statement | Plan step |
| :--- | :--- |
| Filter accept, drop or reject with `protocol` and `dst-port` | `fw-rule`, one per port in a list |
| Filter drop or reject by `src-address-list` or `dst-address-list` | `fw-list`, a drop by address list. An accept by list is not staged |
| NAT `dst-nat` in `dstnat`, `src-nat` in `srcnat` | `fw-nat`, IPv4, keeping `dst-address` and the address lists. A NAT rule without a port matches every protocol. Masquerade and redirect are not staged |
| Address list entry, including a range such as `10.0.0.1-10.0.0.9` | `fw-set` |
| Bridge, with its `bridge port` lines | `net-bridge`, ports included; an MTU becomes `net-mtu` |
| VLAN | `net-vlan`, which names it `<interface>.<id>`: write `name=eth0.20` to stage it |
| Bond, address, route in the main table, DHCP client, WireGuard peer | `net-bond`, `net-address`, `net-route`, `net-dhcp`, `wg-peer` |

`disabled=yes` on a filter, NAT or address-list line is RouterOS's own: the router keeps the rule and doesn't use it. Every other target leaves the line out and says so, and it is not staged.

`fw-nat`, `fw-set` and `fw-list` keep one file per rule or entry under `/etc/storageforge/firewall/net`. A program the script installs, `storageforge-netrules`, builds them whole into nftables `table inet storageforge_net` (an IPv4 and an IPv6 set per list, overlapping entries merged, the drops ahead of `fw-rule`'s) or, without nftables, into iptables chains `SF-NAT-PRE`, `SF-NAT-POST`, `SF-LIST-IN` and `SF-LIST-FWD` with ipset sets. A forward drop matches the port a container was published on. Taking a rule away takes away that file and loads again, so the others stay; the rollback timer only puts a file back or takes one away; and `storageforge-fwrules boot` loads them again after a reboot. nftables NAT in an `inet` table needs Linux 5.2 or later.

### Limiting a RouterOS device's services to its gateways (ros-service-from)

A RouterOS device on a [management subnet](infrastructure-map.md#management-gateways-what-is-no-member) gets **Limit services to the gateways** on its card (`POST /api/devices/<name>/service-from`, `devices.apply`, the password and the second factor again, audited). It makes the report of one change in the language:

```
/ip service set numbers=winbox address=<gateway A>/32,<gateway B>/32,<break-glass>/32
```

and the same for `api`, `api-ssl`, `www`, `www-ssl` and `ssh`: each service then answers the LAN addresses of the subnet's gateways (both of a pair, so a failover keeps working) and the break-glass addresses you give, one address each, at most 8. The gateways masquerade what they forward, so that is where the controller and the operator devices come from. The report works out whether the SSH StorageForge comes in on is still let in: through the gateway that carries the subnet, from its LAN address, when the device's address is on one, else from the controller's own. It is applied as any change is, under the device's own rollback timer: when StorageForge cannot connect afterwards from a new session, the router loads its backup when the time is up. Refused for a device that is not RouterOS, whose address is on no management subnet, or whose gateways have no LAN address in their last reading. Tested on a CHR 7.25.1 (`tests/test_chr_servicefrom.py`, with `SF_CHR_IMAGE`): after the change winbox, the API and SSH answer the gateway's address and refuse another, and with no confirm the router goes back by itself. RouterOS 7.25 calls the property `available-from`; it still takes `address`.

### The network workbench

`/manage#/winbox/firewall?host=<name>` shows a machine's interfaces, addresses, routes and firewall as tables, and stages what you add as lines of the language. **Stage in Changes** (a Linux host, needs `plans.edit`) and **Check & Apply** (a device, needs `devices.apply`) send the draft once, when clicked, and the drawer shows that answer; moving between tabs or refreshing sends nothing, and another machine closes it. The **Network Map** entry needs `map.view`, as the map's own requests do.

**Clone** and **Override** copy a live rule into the form in the language's names: `FORWARD` and `DOCKER-USER` are `forward`, `prerouting` is `dstnat`, a jump keeps its target, and an nftables set is an address list. A value the form doesn't list is kept and marked live. **Override** is the opposite verdict at the top of the same chain, so it is offered only for accept, drop and reject. A rule that matches a list of addresses or interfaces can't be copied into one line, and says so.

On **Connections / Exposure**, **Drop** writes a forward rule for a container's published port, which an input rule can't stop. **Only &lt;LAN&gt;** accepts the private networks the machine has an address in, then drops everyone else.

**New WireGuard Peer** (Interfaces → WireGuard, for a RouterOS device or a Linux host) gives the peer a preshared key unless you choose **none**. WireGuard mixes the key into every handshake beside X25519, which is designed to keep a recording of the tunnel sealed from someone who later breaks X25519 with a quantum computer but does not have the key. **generate** makes it in the vault when you stage the peer (`POST /api/dsl/wg-psk` with `{"machine", "iface", "pubkey"}`; it takes `keys.manage` and your password again), released only to that machine's `wg-peer` use, and shows it once as a `PresharedKey =` line for the peer device. The draft names it, `preshared-key=vault:<name>`, never the key: a key written into the language is refused, a report shows the reference hidden and keeps the draft in memory only, as one with a private key, and the key itself goes in only when the change is applied (on a device, from the vault just before the rollback timer is planted, and a vault that will not give it stops the apply with nothing changed; on a Linux host, as the `wg-peer` step's `psk`, sent with the plan). **none** stages the peer with an X25519-only handshake: the plan warns about it (a device change's report has a note for each peer it adds without `preshared-key`, however the draft was written, and can still be applied), and the [crypto inventory](security.md#crypto-inventory) lists it, from the readings for a host and from the changes applied for a device, whose readings do not list peers.

**Hits** shows what the backend counted: an nftables rule with a `counter`, and RouterOS's bytes and packets. With no counted rule there is no Hits column. RX and TX are the rates between the last two readings of a device with traffic monitoring on, not a live feed, and say when they were read.

## The dashboard

**Dashboard**, the first view of `/manage`, is how the network stands at a glance. It reads only what device readings already hold: nothing on it talks to a device.

- **Status**: how many devices answered their last reading, how many Linux hosts reported in the last 26 hours, active and wireless clients, the number of things to handle, and availability over 30 days. A client seen by several devices (a laptop on Wi-Fi that the router also leased an address to) counts once; a MAC only in an ARP table is not counted.
- **Updates available**: a RouterOS device whose own update check says a newer version is out. StorageForge reads `latest-version` from the device's last check and starts no check of its own, so it says nothing until the device has looked. Nothing here downloads or installs.
- **Connected clients** over 1 hour to 7 days, and Wi-Fi clients within them. A sample is taken every five minutes after the devices are read, into `netdash_samples`, kept 30 days.
- **Things to handle**, worst first: a device not answering, a reading gone stale, a device never read, CPU at 85 % or memory at 90 %, an OSPF neighbour not Full, a BGP session not established, a change still on its timer or lost, Telnet and old SSH ciphers, traffic out of the ordinary, spanning-tree findings (below), firmware the device says is out, and a device's clients or CPU in its last 30 minutes far from the same hour of day over 14 days (2.5 standard deviations, with at least six samples to compare with). A role without `security.view` does not see the changes and the transport warnings.
- **Capacity** (CPU and memory per device, highest first), the **mix** of routers, switches, access points, firewalls and Linux hosts, the **busiest interfaces** over a day when traffic monitoring is on, and recent network **activity** from the audit log.

A device's role is worked out from its reading: a firewall platform; a router when it serves DHCP, runs OSPF or BGP, or routes out of a WAN interface; an access point when it has radios and routes nothing; otherwise a switch. A device never read is shown as not read yet, not guessed at. `GET /api/netdash?range=1h|6h|24h|7d` (`devices.view`).

## Topology

**Topology** draws how routers, switches, access points and the hosts behind them are cabled, from what the devices report, in tiers from the top of the network down. It reads only what device readings already hold.

Where a link comes from, most trusted first:

- **LLDP, CDP and MNDP**: each device's `/ip/neighbor` rows, with the far end's port. A neighbour is matched to a managed device or host by MAC, then address, then name, each only where exactly one fits, so a VRRP MAC two routers share matches neither. When both ends report the same cable, it is drawn once with both port names.
- A port that hears several neighbours over CDP or MNDP and none over LLDP is a broadcast domain, not a cable: they become one **Shared segment** card, an unmanaged switch or hub. On a port where LLDP names a switch, what CDP or MNDP also hears is behind that switch.
- Sightings of the same two devices over a VLAN, bridge or bond fold into the cable between them, shown as **+N**. One heard only over a tunnel (WireGuard, GRE, EoIP, L2TP and the like) is dotted.
- **Spanning tree**: each bridge's priority, mode and whether it is root, and each bridge port's role. A root port is the device's way up; an alternate or backup port is a **blocked** cable, drawn red and dashed. RouterOS 7 is asked with `/interface/bridge/monitor` and `/interface/bridge/port/monitor`; where the port monitor cannot be read, roles come from the port list if it has them.
- **OSPF** adjacencies, which cross tunnels discovery doesn't. A router not managed here is a card named by its router ID. An adjacency that is not Full stays on the map, red and labelled.
- A managed Linux host that no discovery heard hangs off the router that has its MAC in ARP or a lease, its port not known.
- Clients are counted where they connect: at the access point whose registration table lists them, otherwise at the router that leased or saw them. The chip under a card opens the list.

The top of the map is what you added as the edge of your network (an **Internet / WAN**, **ISP modem / ONT**, **Firewall** or **Router** node of your own, or a discovered neighbour you typed as one), then each gateway: a router whose default route leaves through an address no managed machine has. Everything else hangs under its way up, which spanning tree decides where it can.

**The drawing is shared.** Drag cards and the positions are kept for everyone (`devices.manage`; a viewer can move cards to look around, and nothing is saved). **Arrange** lays out the cards in view again, and **Reset layout** forgets every position. Select a card or a link for its details in the side panel: give a link a colour, **hide** a discovered link that is wrong (listed under the map with **Show again**), give a discovered neighbour a better name or type, add **your own node**, and **Draw a link from here** to anything on the map, with the port at each end and a label. **1 / 2 / 3 hops** narrows the map to what is around one card (`#/topology?focus=dev:gw&hops=2`), and a device's page links to it. **Display** choices (detailed or compact cards, curved or straight links, top down or left to right, how much of each port name to show, clients, hosts not placed) are kept in this browser. **Export** saves the whole map as drawn, as PNG or SVG.

Under the map: the discovered links in view, the spanning-tree card (each tree's root, every bridge's mode, priority, root port and cost, and what is worth knowing: a root on the default priority 0x8000 that won on lowest MAC, an access point as root, classic STP, bridges with spanning tree off, more than one tree), links drawn by hand, links hidden by hand and devices with no known connections.

`GET /api/netmap` (`devices.view`) returns the map. The shared drawing (`devices.manage`, each change in the audit log except moving a card): `PUT /api/netmap/layout` (`positions: {id: {x, y}}`, `colors: {linkId: "#rrggbb"}`, null forgets one), `POST /api/netmap/layout/reset` (`keys`, or none for all), `POST`/`PUT`/`DELETE /api/netmap/nodes[/own:N]` (`name`, `kind`, `address`, `notes`), `POST`/`PUT`/`DELETE /api/netmap/links[/hand:N]` (`a`, `b` as map ids, `a_port`, `b_port`, `label`), `POST /api/netmap/hidden` (`key`: a discovered link's id) and `DELETE /api/netmap/hidden?key=…`, `PUT /api/netmap/neighbours/<id>` (`name`, `kind`; both null go back to what discovery says).

The dashboard and topology were modelled on what [MikroTik Manager](https://github.com/2GT-Media-Group-LLC/mikrotik-manager) shows; none of its code is used.

## The network scanner

Off until someone turns it on. With it off, nothing in StorageForge sends a packet to find out what exists, and lab tier 12 checks that with a capture.

Open **Scan**, next to **Map**. Name your networks, turn it on, and **Scan now**, or set it to run every so many hours.

- It's an nmap connect scan (`-sT`) of the top ports. It needs no extra privileges, and the container keeps none.
- Only private networks, no wider than a /20. It won't scan the internet.
- Each machine it finds links back: a host to its **Config** and **Network** pages and the map, a device to its page. Anything StorageForge doesn't manage is marked, with a way to add it.
- It marks what's new since the scan before, and lists what's gone.

Scanning can trip intrusion detection and wake up fragile equipment. Do it on networks you run.

## Traffic monitoring

Off until turned on, under **Traffic**. It sends nothing: each number is a device's own counter, from an ordinary reading.

It stores rates per interface for 14 days, and points out an interface moving far above its own normal (it needs about an hour of history first), and errors or drops where there were none. A counter that goes backwards means a reboot, and that interval is skipped. Linux hosts aren't included yet: this covers devices only.
