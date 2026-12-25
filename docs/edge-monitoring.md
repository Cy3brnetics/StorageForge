# SF Edge: monitoring, visitors and alerts

What the exits and sites of SF Edge (alias SFProxy) send to the edge controller, what the controller keeps and shows, and the alerts
it sends. It is on the `proxy` branch (phase 5 of the [design](superpowers/specs/2026-12-12-sf-edge-design.md#as-built-in-phases-5-and-6)).
**Built and tested in containers on one machine, not lab-tested.**

## What is shipped

Each exit reads its own logs from where it stopped last time and sends a batch to the edge controller over the same TLS connection
and the same signed requests (hybrid Ed25519 and ML-DSA-87) as its bundles, every 30 seconds at most
(`STORAGEFORGE_EDGE_SHIP_EVERY`):

| What | From | Kept of it |
| :--- | :--- | :--- |
| requests | `access.json` | time, client address with its country and network, resource, method, path **cut at `?`**, status, bytes, the rule that decided. Never the query string, a cookie, an Authorization header or a body. |
| TCP and UDP connections | `stream.json` | time, client, resource, status, bytes |
| WAF matches | the exit's own copy of ModSecurity's audit log | rule id and message, resource, client (with its country and network), status. Never what a rule matched. |
| status | the exit | the firewall's counters, the addresses its nftables sets dropped (with their counters), CrowdSec's bans, its certificates' end dates, the WireGuard handshake of each peer |

A site connector sends its status only (it has no access log), including what its targets tried to send out and were dropped.

A batch holds at most 2000 lines and 256 KiB; a node far behind skips ahead and says how much it left out. A batch is kept on the node
and sent again unchanged until the controller takes it, and the controller takes each batch number once, so a line is counted once
even when a reply is lost. The controller refuses a node that sends more often than every 2 seconds. The logs themselves stay on the
node for their 14 days.

## What the controller keeps

Counts, not log lines: per resource and hour, requests, errors (4xx and 5xx), refusals by a rule, WAF matches and blocks, and bytes;
per resource and day, its paths; per visitor (address and resource), first and last seen, requests, errors, refusals, blocks, bytes,
country and network (from the exit's DB-IP Lite databases); each WAF match; and each access rule's hits. **Everything with an address in it, and every count, is deleted after 14
days.** A rule's last hit is kept without an address, so "matched nothing for 30 days" can be told.

## The Monitoring tab

Per resource, the last 24 hours: requests, errors, WAF blocks, each rule's hits, and the top clients, countries and paths. Per exit
and site: when it last pulled and the set it runs, when it last shipped, its tunnels' last handshakes, and (exits) its certificates'
end dates. From the command line: `storageforge-edge monitor [--json]`.

## The Visitors tab and map

The visitors of the last 14 days, with their country, network, requests and blocks, and a world map of them by country. **The map is
drawn in the page from a file the controller serves itself**: Natural Earth's 1:110m countries (public domain), simplified and
projected once into `static/worldmap.json` (174 countries, no Antarctica). No tiles, fonts or scripts come from anywhere else.

From a visitor or a country, an operator can make a plan to:

- **block a country** on a resource (a deny rule put first in its rules),
- **ban** an address or network on every exit (`ban-set`: the exits drop it before anything else),
- add it to **never ban** (`never-ban-set`, admins: CrowdSec's decisions never ban it, and an operator's ban cannot name it).

Each is reviewed and applied with a fresh second factor like any plan. Visitor addresses are shown to anyone with the view role.

## Alerts

Worked out every minute by `serve` (and `storageforge-edge alerts check`):

| Alert | When | Threshold (default) |
| :--- | :--- | :--- |
| certificate expiring | an exit's certificate ends soon, or is still self-signed after a day | `cert_days` (14) |
| not pulling | an exit or a site has not pulled | `silent_minutes` (10) |
| tunnel down | an exit and a site that should be peers have had no WireGuard handshake | `handshake_seconds` (300) |
| WAF block spike | a resource's WAF blocked many requests in the last hour, and many times its usual | `waf_spike_min` (50), `waf_spike_factor` (5) |
| egress dropped | a site connector dropped something one of its targets tried to send out | |
| exit disputed | one prober alone says an exit is down, and the exit still reports: its records are not changed ([health](edge-exit.md)) | `down_after` (60) |
| rule matched nothing | an access rule has matched nothing for 30 days | |
| no sign-in on every path | an allow-no-login rule that does not narrow the path | |

An alert is shown on the page, and sent when it opens, again each day it stays open, and once when it clears. It goes to a webhook
(a JSON POST; https, or http on a private network; no redirects followed) and to an email (SMTP with STARTTLS), when they are set.
Neither names the product: the title is the alert's own words, followed by the display name when one is set.

    storageforge-edge plan new alerts-set --set webhook=https://hooks.example.net/edge \
        --set 'email={"to":"ops@example.net","from":"edge@example.net","host":"smtp.example.net","port":587,"user":"edge"}' \
        --set 'thresholds={"silent_minutes":15}'
    storageforge-edge alerts secret smtp_password      # or webhook_token (a bearer token); read from stdin, kept on the host only
    storageforge-edge alerts test                      # send a test alert
    storageforge-edge alerts list

The SMTP password and the webhook's token are files in the controller's data folder that only its host can write: never in a plan,
the database, the backup or a page. **Alerts leave over classical TLS** (the mail server's and the webhook's): a recorded exception
in the crypto inventory once a channel is set.

## What is not done yet

The main StorageForge controller shows a summary of all this (nodes, findings in its notification center, exposure): see
[SF Edge](edge.md#the-edge-view-in-storageforge). The details stay on the edge controller's own tabs. Nothing here has run in the lab: it has been tested in containers on one machine (an exit, a site connector, a target and the
controller on a throwaway Docker network) and unit-tested.
