# Third-party notices

StorageForge is licensed under the [Apache License, version 2.0](LICENSE). The container images it builds also carry software
written by other people, under those people's own licences. This file lists that software, so you know what you run and what
its licences ask of you. Each component keeps its own copyright and licence: the Apache licence of StorageForge does not change
them.

The versions below are the ones pinned in [`storageforge-indexer/Dockerfile`](storageforge-indexer/Dockerfile) and the lock
files next to it at the time of writing. The pinned files are the source of truth; if this list and them disagree, they win.
The CI SBOM job writes a full CycloneDX bill of materials for every build.

## How StorageForge is distributed today

StorageForge is distributed as source code. You build the images yourself with `docker compose up --build`, which downloads
each component from its own project or from the [Wolfi](https://wolfi.dev) package repository. StorageForge does not publish
prebuilt images at present.

If prebuilt images are published later, two things change, and they will be dealt with before that happens:

- **GPL and LGPL components** (BusyBox, the Linux kernel of the key enclave, the sfnet tools, psycopg) come with the duty to
  offer their corresponding source. Each one's source is at the link below, at the version given.
- **nmap** is under the Nmap Public Source License, which does not allow it to be redistributed as part of a commercial
  product without a licence from its authors. Anyone who sells or bundles an image that contains it needs that licence. Building
  the image for your own use is not redistribution.

## Container images

| Component | Version | Licence | Where it is used | Source |
| :--- | :--- | :--- | :--- | :--- |
| Wolfi base packages (Python 3.14, OpenSSL, ca-certificates, tzdata, zlib, libstdc++) | rolling | Various permissive (PSF-2.0, Apache-2.0, MPL-2.0, public domain, GPL with runtime exception) | Every image | [wolfi.dev](https://github.com/wolfi-dev/os) |
| BusyBox | from Wolfi | GPL-2.0-only | Shells in the images | [busybox.net](https://busybox.net) |
| netcat (OpenBSD) | from Wolfi | BSD-3-Clause | Edge functions' container: its supervisor's health probe | [libressl/openbsd](https://github.com/openbsd/src/tree/master/usr.bin/nc) |
| tini | from Wolfi | MIT | Init in the controller image | [krallin/tini](https://github.com/krallin/tini) |
| PostgreSQL client tools | 17, from Wolfi | PostgreSQL Licence | Controller image, PostgreSQL build only | [postgresql.org](https://www.postgresql.org) |
| net-snmp (`snmpwalk`) | from Wolfi | BSD-style (net-snmp licence) | Controller image | [net-snmp.org](http://www.net-snmp.org) |
| OpenSSH | 10.6p1 | BSD-style (OpenSSH licence) | Controller image | [openssh.com](https://www.openssh.com) |
| nmap | 7.991 | Nmap Public Source License | Controller image | [nmap.org](https://nmap.org) |
| nginx | 1.31.9 | BSD-2-Clause | TLS proxy image | [nginx.org](https://nginx.org) |
| Linux kernel | 6.18.71, with any mainline commits in `storageforge-indexer/enclave/image/kernel-patches/` (GPL too; none now) | GPL-2.0-only | Key enclave VM | [kernel.org](https://www.kernel.org) |
| Firecracker | v1.18.0 | Apache-2.0 | Key enclave | [firecracker-microvm/firecracker](https://github.com/firecracker-microvm/firecracker) |
| Tailscale | 1.104.7 | BSD-3-Clause | Tailscale add-on image | [tailscale/tailscale](https://github.com/tailscale/tailscale) |
| nftables | from Wolfi | GPL-2.0-only | Tailscale add-on image | [netfilter.org](https://netfilter.org/projects/nftables/) |
| bash, coreutils, grep | from Wolfi | GPL-3.0-or-later | sfnet image; bash in the edge site and exit images too (the path probe) | [gnu.org](https://www.gnu.org) |
| iputils (`ping`) | from Wolfi | BSD-3-Clause and GPL-2.0-or-later | Edge site and exit images: the path probe | [iputils/iputils](https://github.com/iputils/iputils) |
| iproute2 | from Wolfi | GPL-2.0-or-later | sfnet image | [kernel.org](https://git.kernel.org/pub/scm/network/iproute2/iproute2.git) |
| wireguard-tools | from Wolfi | GPL-2.0-only | sfnet image | [wireguard.com](https://www.wireguard.com) |
| PowerDNS Authoritative Server | 5.0.10, the upstream image `powerdns/pdns-auth-50` pinned by digest, pulled, not redistributed in an image of ours | GPL-2.0-only | Edge controller: the hidden primary of the domains the exits serve (its own container) | [powerdns.com](https://github.com/PowerDNS/pdns) |
| NSD | from Wolfi | BSD-3-Clause | Edge exit: the secondary nameserver of the domains it serves | [nlnetlabs.nl](https://github.com/NLnetLabs/nsd) |
| workerd | v1.20261210.1, the project's release binary pinned by SHA-256 (Wolfi does not package it); its LICENSE in the image at /usr/share/licenses/workerd | Apache-2.0 | Edge exit: the edge functions' container, which runs the workers attached to the resources an exit serves | [cloudflare/workerd](https://github.com/cloudflare/workerd) |
| DB-IP Lite country and ASN databases (data, not a program) | monthly, fetched by each exit at run time, not in the image | CC BY 4.0: "IP Geolocation by DB-IP" | Edge exit: the country and network of a visitor's address, shown on the edge controller's Visitors page | [db-ip.com](https://db-ip.com/db/lite.php) |
| ClamAV (`clamd`, `freshclam`) | from Wolfi | GPL-2.0-only, run as separate programs | SF Files image: scans every upload before it reaches a host | [clamav.net](https://www.clamav.net) |

StorageForge runs these programs as separate programs. It does not link to the GPL ones.

## In the web interface

| Component | Version | Licence | Notice |
| :--- | :--- | :--- | :--- |
| xterm.js and `@xterm/addon-fit` | 6.0.0 and 0.11.0 | MIT | [`static/xterm-LICENSE.txt`](storageforge-indexer/storageforge_index/static/xterm-LICENSE.txt) |
| Natural Earth 1:110m Admin 0 countries (outlines only, simplified, Antarctica left out) | GitHub `nvkelso/natural-earth-vector`, master as of 2026-12-12 | Public domain | The edge controller's Visitors map (its `static/worldmap.json`). "Made with Natural Earth." [naturalearthdata.com](https://www.naturalearthdata.com/about/terms-of-use/) |

## Python packages

Pinned in [`docker/requirements.lock`](storageforge-indexer/docker/requirements.lock) and
[`docker/requirements-postgres.lock`](storageforge-indexer/docker/requirements-postgres.lock).

| Package | Licence |
| :--- | :--- |
| blinker, cffi, deprecated, flask-limiter, flask-login, limits, ordered-set, PyYAML, setuptools | MIT |
| click, Flask, itsdangerous, Jinja2, MarkupSafe, pycparser, Werkzeug | BSD-3-Clause |
| dnspython | ISC |
| wrapt | BSD-2-Clause |
| cryptography | Apache-2.0 or BSD-3-Clause |
| packaging | Apache-2.0 or BSD-2-Clause |
| typing-extensions | PSF-2.0 |
| waitress | ZPL-2.1 |
| psycopg, psycopg-binary (PostgreSQL build only) | LGPL-3.0-only |

psycopg is used unmodified, as a separate library that you may replace with another build of it.

## Rust crates

The agent, wire and enclave crates depend on crates pinned in
[`Cargo.lock`](storageforge-indexer/Cargo.lock). They are under MIT, Apache-2.0, BSD-3-Clause and Unicode-3.0 licences, or a
choice between them. Where a crate offers a choice, StorageForge takes MIT (for example `r-efi`). `cargo about` or
`cargo license` run in `storageforge-indexer/` lists each crate with its licence.

## Tools the Toolbox installs

Tools installed from the [Toolbox](docs/toolbox.md) are not part of StorageForge. They are downloaded from their own projects
onto your hosts, under their own licences, which the Toolbox shows on each tool's page.
