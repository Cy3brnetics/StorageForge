"""What an account may do: the permission catalog, the built-in roles and which permission each route needs.
Roles only bundle permissions, and the code only ever asks about permissions. Custom roles are rows in `roles` (users.py)."""
from __future__ import annotations

import re

# group, then (permission, what it allows, high risk: it can lead to root on enrolled hosts)
CATALOG = (
    ('Search', (
        ('search.files', 'Search files across hosts', False),)),
    ('Inventory', (
        ('hosts.view', 'See hosts, the graph, capacity and designs', False),
        ('files.browse', 'Browse folders, copies, cold data and file changes', False),
        ('services.view', 'See Docker, Git and shares from the index', False),
        ('configs.view', 'See saved host configurations', False),)),
    ('Logs', (
        ('logs.view', 'Read the activity log and command output', False),
        ('hostlogs.view', "Read hosts' journals as scans collected them: sign-ins, sudo commands, service output", False),
        ('hostlogs.rules', 'Create, change and turn off log rules, which decide what a host logging raises a notification for, and say which address each host sends netconsole messages from', False),
        ('audit.view', 'Read the audit log', False),
        ('audit.verify', 'Verify the audit chain and sign evidence (unlocks the vault)', False),)),
    ('Scans', (
        ('scans.view', 'See scan jobs', False),
        ('scans.run', 'Run scans, set scan schedules and ignore lists', False),)),
    ('Planning', (
        ('plans.view', 'See moves, changes, tasks and schedules', False),
        ('plans.edit', 'Create and edit plans, tasks, shares and designs', True),
        ('plans.scripts', 'Download generated scripts and config bundles', False),
        ('hosts.command', 'Write and deploy raw commands, which run as root: command schedules, task command blocks, move hooks', True),
        ('cloudinit.edit', 'Create and change cloud-init templates, whose commands and files run as root on every new VM made from them', True),)),
    ('Deploy', (
        ('deploy.view', 'See deploys, runs and jobs', False),
        ('notifications.manage', 'Acknowledge, snooze and mute notifications. Critical ones, drift and security findings can only be acknowledged', False),
        ('deploy.report', 'Dry runs, job logs and snapshot browsing', False),
        ('deploy.apply', 'Apply deploys, run and pause jobs and schedules', True),
        ('deploy.destructive', 'Destructive applies, cutover and restore', True),
        ('deploy.setup', 'Make the deploy keys and adopt hosts', True),)),
    ('Live hosts', (
        ('git.live', 'Read Git status and history over SSH', False),
        ('git.sync', 'Run Git sync on hosts', True),)),
    ('Security', (
        ('security.view', 'See what hosts report: posture, holds, decoys, access control, quarantine, integrity and compliance', False),
        ('security.manage', 'Measure hosts, relabel, quarantine addresses, run AIDE and Lynis, sample files and set baselines', True),
        ('security.emergency', 'Pull the brake, airgap a host, apply and release holds, set retention policies, and use the offline key', True),
        ('security.sentinel', 'Set up the sentinel and its decoys, arm it, and with deploy.apply deploy, re-arm or remove it', True),)),
    ('Infrastructure', (
        ('workloads.view', 'See containers, VMs and instances across hosts, from the index', False),
        ('map.view', 'See interfaces, routes and listeners, from the index. Firewall rules and exposure also need security.view', False),
        ('map.edit', 'Save map views', False),)),
    ('Network devices', (
        ('devices.view', 'See routers, switches and firewalls, and the changes made to them, from the index', False),
        ('devices.manage', 'Add and remove devices, and read them', True),
        ('devices.apply', 'Change a device. Each change has a rollback timer on the device, and this is still root on your network', True),
        ('netscan.view', 'See what the nmap scanner found, and traffic statistics', False),
        ('netscan.run', 'Turn the nmap scanner and traffic monitoring on and off, name the ranges, run a scan', True),)),
    ('Consoles', (
        ('console.open', 'Open a terminal on a host or VM, or its serial console, from the web UI: whatever its login may do', True),
        ('console.recordings', 'List and download console recordings, which hold everything typed, passwords too', True),)),
    ('Host access', (
        ('keys.view', 'See public keys, bindings and scan access', False),
        ('keys.manage', 'Generate, install, bind and remove SSH keys', True),
        ('agent.privilege', "Give a host's agent a plugin that declares privileges on the host, or accept a new receiver key for its tunnel", True),
        ('access.manage', 'Confirm host keys and grant scan or deploy access', True),
        ('sfnet.devices', "Enrol and revoke operator devices: a person's laptop or phone that reaches every member's SSH and administration panels over the private network", True),
        ('hostusers.manage', 'Add, change and remove Linux and Samba accounts on enrolled hosts, and set their passwords. Applying also takes deploy.apply, a privileged group such as sudo takes hosts.command', True),
        ('hosts.retire', 'Retire hosts', False),)),
    ('Administration', (
        ('users.manage', 'See who has used the web UI, and turn a person off here', False),
        ('roles.manage', 'Create and change custom roles, and say which sign-in groups give which role', False),
        ('accounts.manage', 'Invite new people: make their sign-in accounts, each with a one-time link, renew and take back the links', True),
        ('settings.manage', 'Change report URL, alert channels and the example host', True),
        ('backups.view', 'See backups', False),
        ('backups.manage', 'Make backups and set where they are copied', True),)),
)
ALL = frozenset(p for _, perms in CATALOG for p, _, _ in perms)
HIGH_RISK = frozenset(p for _, perms in CATALOG for p, _, risky in perms if risky)

_VIEWER = frozenset({'search.files', 'hosts.view', 'files.browse', 'services.view', 'configs.view', 'logs.view', 'audit.view',
                     'scans.view', 'plans.view', 'deploy.view', 'keys.view', 'backups.view', 'security.view', 'workloads.view', 'map.view', 'devices.view', 'netscan.view'})
# Built-in roles cannot be changed or removed. Without a role here or in `roles`, an account may do nothing.
BUILTIN = {
    'search': ('Searches files across hosts, and nothing else', frozenset({'search.files'})),
    'viewer': ('Browses and searches', _VIEWER),
    'operator': ('Also plans, scans and deploys', _VIEWER | {'hostlogs.view', 'hostlogs.rules', 'notifications.manage', 'scans.run','plans.edit', 'cloudinit.edit', 'plans.scripts', 'deploy.report', 'deploy.apply',
                                                            'deploy.destructive', 'deploy.setup', 'git.live', 'git.sync', 'security.manage', 'map.edit', 'devices.manage', 'devices.apply', 'netscan.run'}),
    'admin': ('Everything, including keys, accounts and settings', ALL),
}

# Routes every signed-in person may reach: their own session, confirmation, route key and page settings. Signing in is the sign-in
# service's (identity.py); /api/breakglass exists only on the break-glass socket (breakglass.py); /api/account/code is a person's own
# confirmation code, which reads who they are from the proxy itself (routes_setup.py).
ANYONE = ('/api/logout', '/api/session/alive', '/api/reauth', '/api/reauth/webauthn', '/api/routecode', '/api/me', '/api/version', '/api/breakglass',
          '/api/branding', '/api/licences', '/api/account/code')
# An account's own hardware keys (the vault's step-up, not a sign-in): any signed-in account lists, enrolls, touches and removes
# its own. The routes touch nothing but current_user's keys, and enrolling or removing still takes a fresh confirmation and, once a
# key is there, a touch on it. What a touch unlocks (holds, the offline key, the airgap) keeps its own permission below.
OWN_KEYS = ((('GET', 'HEAD'), re.compile(r'/api/security/webauthn')),
            (('POST',), re.compile(r'/api/security/webauthn/(register|assert)/(begin|finish)')),
            (('DELETE',), re.compile(r'/api/security/webauthn/\d+')))
READ = ('GET', 'HEAD')
_ANY = ('GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH')
_WRITE = ('POST', 'PUT', 'DELETE', 'PATCH')
# First match wins. See required() for a route that matches nothing.
_RULES = tuple((methods, re.compile(pattern), perm) for methods, pattern, perm in (
    (_ANY, r'/api/users(/.*)?', 'users.manage'),
    (_ANY, r'/api/hostusers(/.*)?', 'hostusers.manage'),            # accounts on the hosts themselves (hostusers.py); applying asks for deploy.apply in the route
    (READ, r'/api/roles', 'users.manage'),                             # who manages users or roles needs to list them (see _ALSO_ALLOW below)
    (_ANY, r'/api/roles(/.*)?', 'roles.manage'),
    (_ANY, r'/api/setup/invites(/[^/]+/(renew|revoke))?', 'accounts.manage'),     # invites (invites.py): new accounts and their one-time links
    (READ, r'/api/setup/codes', 'accounts.manage'),                   # a person's confirmation code, to help them (codecatch.py)
    (READ, r'/api/setup/state', 'settings.manage'),                   # the Setup page: the web authority, people and servers (see _ALSO_ALLOW)
    (('POST',), r'/api/setup/dismiss', 'settings.manage'),           # this person's own Setup page put away; whoever may see it (see _ALSO_ALLOW)
    (('POST',), r'/api/setup/tls', 'settings.manage'),               # a request to the signer: reissue, switch, a new authority (tlssigner.py)
    (_ANY, r'/api/setup/servers(/.*)?', 'keys.manage'),             # servers in bulk (hostbatch.py): keys installed; the routes also take access.manage, and scans.run or plans.edit for those options
    (_ANY, r'/api/deploy/settings(/.*)?', 'settings.manage'),
    (('PUT',), r'/api/console/settings', 'settings.manage'),
    (READ, r'/api/console/recordings(/.*)?', 'console.recordings'),
    (_ANY, r'/api/console(/.*)?', 'console.open'),
    (_WRITE, r'/api/planner/example', 'settings.manage'),
    (('POST',), r'/api/version/check', 'settings.manage'),
    (('PUT',), r'/api/settings/branding', 'settings.manage'),       # the display name, logo and favicon every page shows (branding.py)
    (_ANY, r'/api/settings/features', 'settings.manage'),           # the feature switches (features.py); /api/me says which are off to anyone
    (_ANY, r'/api/settings/session', 'settings.manage'),            # the idle sign-out's minutes (users.idle_minutes); /api/me gives them to anyone
    # post-quantum SSH key exchange (routes_pq.py): the policy and its exceptions are an admin's, each with a fresh password and step-up
    (READ, r'/api/crypto/ssh', 'security.view'),
    (READ, r'/api/crypto/inventory', 'security.view'),               # the crypto inventory (cryptoinventory.py): what is recorded, no connection to a host
    (READ, r'/api/crypto/ssh/host/[^/]+', 'hosts.view'),
    (READ, r'/api/crypto/ssh/device/[^/]+', 'devices.view'),
    (('PUT',), r'/api/crypto/ssh/policy', 'settings.manage'),
    (('POST',), r'/api/crypto/ssh/exceptions', 'settings.manage'),
    (('DELETE',), r'/api/crypto/ssh/exceptions/[^/]+/[^/]+', 'settings.manage'),     # the route refuses a kind other than host, device or address
    (('POST',), r'/api/crypto/ssh/acknowledge', 'settings.manage'),     # an admin checked the host: what is stale on it now is dropped (pqallow)
    (('POST',), r'/api/crypto/ssh/probe', 'scans.run'),                # a known host's or device's SSH port only (not an address): reads its offer, never logs in
    (_WRITE, r'/api/planner/offsite', 'plans.edit'),
    (_ANY, r'/api/audit/verify', 'audit.verify'),
    (READ, r'/api/audit', 'audit.view'),
    (READ, r'/api/log(/.*)?', 'logs.view'),
    (READ, r'/api/hostlogs(/.*)?', 'hostlogs.view'),
    (_WRITE, r'/api/hostlogs/rules(/\d+)?', 'hostlogs.rules'),
    (_WRITE, r'/api/hostlogs/netconsole/[^/]+', 'hostlogs.rules'),     # whose name netconsole packets from an address are stored in

    (READ, r'/api/search(/hosts)?', 'search.files'),
    (READ, r'/api/planner/versions(/\d+)?', 'plans.view'),            # saved versions of a design (design_versions.py)
    (('POST',), r'/api/planner/versions/compare', 'plans.view'),      # a read: it saves nothing
    (READ, r'/api/cli/catalog', 'hosts.view'),
    (READ, r'/api/datacenter(/locations)?', 'hosts.view'),            # the Datacenter page: what the index holds, and where machines stand
    (_WRITE, r'/api/datacenter/locations/[^/]+', 'map.edit'),        # a machine's site, room, rack and note, as the map's annotations
    (READ, r'/api/(hosts|disks|graph|canvas|capacity|planner/.*)', 'hosts.view'),
    (READ, r'/api/hosts/[^/]+/schedule', 'hosts.view'),
    (READ, r'/api/hosts/[^/]+/paths', 'hosts.view'),                 # a host's paths and their state (hostpaths.py): the index only
    (READ, r'/api/hosts/[^/]+/preupdate(/[^/]+/restore)?', 'hosts.view'),            # pre-update snapshots, their records and restore steps (preupdate.py)
    (('PUT',), r'/api/hosts/[^/]+/preupdate', 'plans.edit'),                       # the policy: a deploy (deploy.apply) puts it on the host
    (('POST',), r'/api/hosts/[^/]+/preupdate/[^/]+/tested', 'deploy.destructive'),   # a person says a rollback to it worked
    (_WRITE, r'/api/hosts/[^/]+/paths(/order|/\d+(/test)?)?', 'access.manage'),   # where connections go, checked by the pinned key, as a host key confirm
    (READ, r'/api/(browse|fs/browse|file-changes|dupes|filemap|files/ignore|folders/.*)', 'files.browse'),
    (_ANY, r'/api/files-index/tokens(/[^/]+)?', 'settings.manage'),     # SF Files' read tokens (filesindex.py): an admin's, password confirmed
    (READ, r'/api/files-index/v1/.*', 'files.browse'),                # SF Files' bearer routes; a session alone gets nothing from them
    (('POST',), r'/api/files-index/v1/refresh', 'files.browse'),     # SF Files' write-back: a bearer token with write_back only
    (READ, r'/api/copies(/sides)?', 'files.browse'),                   # copies on other hosts (copies.py): what the duplicates views show, as pairs
    (('POST',), r'/api/copies/(sync|dismiss)', 'plans.edit'),          # a sync is saved as a Moves plan; deploying it asks again
    (READ, r'/api/clamav/hosts/[^/]+/setup-script', 'deploy.report'),
    (READ, r'/api/clamav', 'files.browse'),
    (('POST',), r'/api/clamav/hosts/[^/]+/config', 'deploy.apply'),
    (('POST',), r'/api/clamav/hosts/[^/]+/collect', 'deploy.report'),
    (('POST',), r'/api/clamav/detections/\d+/(quarantine|restore|ignore)', 'deploy.destructive'),
    (READ, r'/api/(docker(/.*)?|git|git/ignore|shares/check|shares/protocols|shares/old)', 'services.view'),
    (READ, r'/api/security/compliance/script', 'plans.scripts'),
    (('POST',), r'/api/security/evidence', 'audit.verify'),                 # unlocks the vault, so not audit.view alone: the view checks that too
    (('POST',), r'/api/security/sentinel', 'security.sentinel'),
    (('POST',), r'/api/security/(compliance/reconverge|integrity/stage|worm/preview/stage|mac/context/stage|mac/apparmor/stage|firewall/shares/stage)', 'plans.edit'),
    (_WRITE, r'/api/security/dash(/\d+)?', 'security.manage'),
    (('POST',), r'/api/security/(waivers|profiles|worm/policies/apply|worm/preview|integrity/aide/watch|mac/identity/deploy|mac/noise|mac/context|firewall/tiers|firewall/reconcile|behavior/thresholds|behavior/filters|behavior/falco|behavior/yara|behavior/yara/rules|malware/preview|packages/check|packages/bundle)', 'security.manage'),
    (('DELETE',), r'/api/security/(waivers|profiles|behavior/yara/rules)/\d+', 'security.manage'),
    (('DELETE',), r'/api/security/worm/policies/\d+', 'security.emergency'),
    (('POST',), r'/api/security/(worm/freeze|worm/policies|incident/clean-room/sweep|threats/kill|playbooks|playbooks/runs/\d+)', 'security.emergency'),
    (('DELETE',), r'/api/security/playbooks/\d+', 'security.emergency'),
    (('POST', 'DELETE'), r'/api/workloads/captures(/\d+)?', 'plans.edit'),      # adopting a workload saves its capture, as saving a plan does
    (READ, r'/api/workloads(/.*)?', 'workloads.view'),
    (READ, r'/api/toolbox/exposure', 'security.view'),                 # what each tool listens on, and to whom: how to get in
    (READ, r'/api/toolbox(/.*)?', 'workloads.view'),                   # the catalog, installs, status tiles, actions, updates
    (('POST',), r'/api/toolbox/(preview|bundles/preview|catalog/validate)', 'workloads.view'),      # reads: a plan or a check shown, nothing saved
    (_WRITE, r'/api/toolbox/(catalog/(custom|sign|update)|signers)(/.*)?', 'hosts.command'),    # a custom entry is root on the host by another name
    (_WRITE, r'/api/toolbox/(stage|bundles(/.*)?|profiles(/.*)?|overrides/[^/]+/[^/]+|[^/]+/[^/]+/actions/[^/]+)', 'plans.edit'),     # saves a change plan, bundle or role profile; deploying it asks again
    (READ, r'/api/netscan(/.*)?', 'netscan.view'),
    (_WRITE, r'/api/netscan(/.*)?', 'netscan.run'),
    (READ, r'/api/traffic', 'netscan.view'),
    (_WRITE, r'/api/traffic(/.*)?', 'netscan.run'),
    (('POST',), r'/api/devices/changes/\d+/(apply|confirm)', 'devices.apply'),
    (('POST',), r'/api/devices/[^/]+/report', 'devices.apply'),
    (('POST',), r'/api/devices/[^/]+/service-from', 'devices.apply'),    # ros-service-from: a report, applied as any change is
    (READ, r'/api/devices/changes/\d+', 'security.view'),       # a change holds the rule and its device commands, which /api/devices/<name> cuts out for a role without this (SF-63)
    (READ, r'/api/devices(/.*)?', 'devices.view'),
    (READ, r'/api/fleet', 'devices.view'),
    (READ, r'/api/(netmap|netdash)', 'devices.view'),                 # the network map and dashboard: what devices report, nothing more
    (_WRITE, r'/api/netmap/(layout|layout/reset|nodes|nodes/[^/]+|links|links/[^/]+|hidden|neighbours/[^/]+)', 'devices.manage'),     # the shared drawing
    (('POST',), r'/api/dsl/compile', 'devices.view'),
    (('POST',), r'/api/dsl/whatif', 'security.view'),
    (('POST',), r'/api/dsl/wg-psk', 'keys.manage'),                    # a WireGuard peer's preshared key, made in the vault as the Keys page makes a secret
    (('POST',), r'/api/dsl/stage', 'plans.edit'),
    (READ, r'/api/dsl/of', 'security.view'),
    (_WRITE, r'/api/devices(/.*)?', 'devices.manage'),
    (READ, r'/api/map/(exposure|reach|coverage)', 'security.view'),
    (('PUT',), r'/api/planner/infrastructure', 'plans.edit'),
    (READ, r'/api/map/designs/migration-preview', 'plans.edit'),
    (READ, r'/api/map/designs/\d+/export', 'plans.scripts'),
    (READ, r'/api/changes/\d+/export/(terraform|opentofu|puppet)', 'plans.scripts'),     # a change plan's workloads as Terraform, OpenTofu or Puppet
    (READ, r'/api/(network|map(/.*)?)', 'map.view'),
    (_WRITE, r'/api/map/(views|manual|annotations)(/\d+)?', 'map.edit'),
    (('PUT',), r'/api/map/views/defaults', 'settings.manage'),
    (('POST',), r'/api/map/whatif', 'security.view'),
    (('POST',), r'/api/map/stage', 'plans.edit'),
    (('POST',), r'/api/map/placeholders/.+/promote', 'keys.manage'),
    (_WRITE, r'/api/map/designs(/\d+)?', 'plans.edit'),
    (('POST',), r'/api/map/designs/\d+/stage', 'plans.edit'),
    (READ, r'/api/(firewall|exposure)', 'security.view'),
    (('POST',), r'/api/infra/measure', 'security.manage'),
    (READ, r'/api/desktop/profiles(/[^/]+/render)?', 'plans.view'),
    (('PUT', 'DELETE'), r'/api/desktop/profiles/[^/]+', 'plans.edit'),
    (('POST',), r'/api/desktop/render', 'plans.edit'),          # a profile being edited, as text: nothing is saved. A saved one is read with GET
    (('POST',), r'/api/cloudinit/(render|from-step)', 'plans.view'),  # reads: the files a step would deliver, a body from a step; nothing saved
    (('PUT', 'DELETE'), r'/api/cloudinit/templates/[^/]+', 'cloudinit.edit'),     # saving one with commands, files, extra or a keyed sudo user also takes hosts.command
    (READ, r'/api/cloudinit(/.*)?', 'plans.view'),                     # templates, their versions and comparisons
    (READ, r'/api/os-install/offer', 'plans.view'),
    (('POST',), r'/api/os-install/plan', 'plans.edit'),
    # access rules (accessrules.py): they say how to get in, so reading them is security.view, as the firewall view is
    (READ, r'/api/access-rules', 'security.view'),
    (('POST',), r'/api/access-rules/evaluate', 'security.view'),    # a what-if against the rules: reads only
    (('PUT', 'DELETE'), r'/api/access-rules/lists/[^/]+', 'security.manage'),
    (('PUT',), r'/api/access-rules/rules/[^/]+', 'security.manage'),    # a plan loads them, with its rollback timer
    (READ, r'/api/sfnet/(traffic|rules/preview)', 'security.view'),
    (READ, r'/api/ring', 'security.view'),                     # relay paths, measured: which member reaches which
    (('POST',), r'/api/ring/(measure|member)', 'security.manage'),   # the path probe on or off, a member's relay role and domain
    (READ, r'/api/lockdown(/[^/]+/preflight)?', 'security.view'),    # each host's lockdown and who it would cut; a preflight tries the ports, changes nothing
    (('POST',), r'/api/lockdown/(plan|settings|ui-start|ui-confirm|ui-off|[^/]+(/ack|/fix)?)', 'security.manage'),   # each also takes a fresh second factor, and is audited
    (('POST',), r'/api/sfnet/rules/plan', 'plans.edit'),           # saves a plan that loads the default deny on each member; runs nothing
    (READ, r'/api/sfnet/gateways', 'security.view'),                 # management gateways: subnets, gateways, each BMC's checklist
    (('POST',), r'/api/sfnet/gateways(/remove|/failover|/bmc|/plan)?', 'security.manage'),   # each also takes a fresh second factor, and is audited
    (READ, r'/api/sfnet/devices', 'security.view'),                  # operator devices: who has one, their addresses and hubs, never a key
    (('POST',), r'/api/sfnet/devices(/plan|/\d+/(revoke|profile))?', 'sfnet.devices'),   # owner and admin only: each also takes a fresh second factor
    (READ, r'/api/sfnet(/directory)?', 'hosts.view'),
    (('POST',), r'/api/sfnet(/directory)?', 'security.manage'),
    (('POST',), r'/api/sfnet/members(/remove|/rotate)?', 'security.manage'),
    (('POST',), r'/api/sfnet/controller(/apply)?', 'security.manage'),
    (('POST',), r'/api/sfnet/psk', 'security.manage'),          # new preshared keys at the next plan
    (('POST',), r'/api/sfnet/plan', 'plans.edit'),
    (('POST',), r'/api/sfnet/directory/plan', 'plans.edit'),     # saves a plan that gives each member the signed directory; runs nothing
    # the edge controller (routes_edge.py): what it reports and the wizard's candidates read the index; adopting one, accepting its
    # certificate and asking which certificate an address presents are security.manage; the wizard's plan runs nothing
    (READ, r'/api/edge(/candidates|/setup-status)?', 'hosts.view'),
    (('POST',), r'/api/edge/check', 'hosts.view'),                    # the answers checked, nothing saved
    (('POST',), r'/api/edge/plan', 'plans.edit'),
    (('POST',), r'/api/edge/setup-status/mark', 'plans.edit'),
    (('POST',), r'/api/edge/setup-status/check', 'scans.run'),        # one request to the first resource, as a scan is
    (('POST',), r'/api/edge/refresh', 'scans.run'),                   # asks the edge controller now: an operator's, as a scan is
    (('POST',), r'/api/edge/(adopt|certificate|offered)', 'security.manage'),
    (READ, r'/api/infra/settings', 'hosts.view'),
    (('POST',), r'/api/infra/settings', 'security.manage'),

    # generated scripts name paths, logins and hosts in a form that can be run
    (READ, r'/api/.*/(script|ansible|install-script|cron|bundle)', 'plans.scripts'),
    (('POST',), r'/api/tasks/script', 'plans.scripts'),
    (READ, r'/api/hostconfigs(/.*)?', 'configs.view'),

    (READ, r'/api/jobs', 'scans.view'),
    (READ, r'/api/scans/signing', 'scans.view'),                       # signed scan payloads (scansign.py): what each host's last scan was
    (('PUT',), r'/api/scans/signing', 'keys.manage'),                  # what a host is trusted to sign with is key management: admins, not operators
    (('DELETE',), r'/api/scans/signing/[^/]+', 'keys.manage'),         # forgetting a pinned key lets the next signer be pinned in its place
    (_WRITE, r'/api/scan(/all)?', 'scans.run'),
    (_WRITE, r'/api/hosts/[^/]+/schedule', 'scans.run'),
    (_WRITE, r'/api/(files/ignore|git/ignore|git/survey)', 'scans.run'),

    (READ, r'/api/(moves|changes|tasks|vm|clone)(/.*)?', 'plans.view'),
    (READ, r'/api/scheduler/(runs|schedules/\d+/runs)', 'logs.view'),   # what a run printed, as /api/log/output
    (READ, r'/api/scheduler(/.*)?', 'plans.view'),
    (_WRITE, r'/api/(moves|changes|tasks|shares|planner|vm|clone)(/.*)?', 'plans.edit'),
    (('POST',), r'/api/scheduler/schedules/\d+/(run|pause|token)', 'deploy.apply'),
    (('POST',), r'/api/scheduler/schedules/\d+/verify', 'deploy.report'),
    (_WRITE, r'/api/scheduler/schedules(/\d+)?', 'plans.edit'),
    (('POST',), r'/api/(jobs|scheduler)/report', 'deploy.apply'),     # jobs report with a bearer token and no session
    (('POST',), r'/api/jobs/state', 'deploy.apply'),                  # likewise

    (READ, r'/api/deploy(/.*)?', 'deploy.view'),
    (READ, r'/api/notifications(/.*)?', 'deploy.view'),                # the same alerts /api/deploy has always listed, ranked
    (('POST',), r'/api/notifications/(fix|undo)/.+', 'plans.edit'),     # it saves a change plan, which is what plans.edit is for. Deploying it asks again
    (_WRITE, r'/api/notifications/.+', 'notifications.manage'),
    (READ, r'/api/remote/nodes', 'deploy.view'),
    (('POST',), r'/api/remote/nodes(/\d+/adopt)?', 'deploy.setup'),
    (('DELETE',), r'/api/remote/nodes/\d+', 'deploy.setup'),
    (('POST',), r'/api/deploy/(setup-script|adopt)', 'deploy.setup'),
    (('POST',), r'/api/deploy/access', 'access.manage'),
    (('POST',), r'/api/deploy/start', 'deploy.report'),               # apply and destructive are checked in the route
    (('POST',), r'/api/deploy/check', 'deploy.report'),
    (('POST',), r'/api/deploy/groups/[^/]+/(cancel|retry)', 'deploy.apply'),
    (('POST',), r'/api/deploy/jobs/refresh', 'deploy.report'),
    (('POST',), r'/api/deploy/jobs/[^/]+/(dryrun|log|snapshots|browse|status)', 'deploy.report'),
    (('POST',), r'/api/deploy/jobs/[^/]+/(cutover|restore)', 'deploy.destructive'),
    (('POST',), r'/api/deploy/jobs/[^/]+/dedupe', 'deploy.apply'),
    (('POST',), r'/api/deploy/jobs/[^/]+/(run|verify|check|pause|resume)', 'deploy.apply'),
    (('POST',), r'/api/deploy/jobs/[^/]+/(retention|edit)', 'deploy.destructive'),      # a lower count deletes snapshots
    (('POST',), r'/api/deploy/jobs/[^/]+/forget', 'deploy.apply'),
    (('POST',), r'/api/deploy/snapjobs/probe', 'deploy.report'),
    (('POST',), r'/api/deploy/snapjobs/(import|snapper)', 'deploy.apply'),
    (('POST',), r'/api/deploy/backupjobs/probe', 'deploy.report'),    # a signed, read-only look as root; GET is deploy.view, above
    (('POST',), r'/api/deploy/backupjobs/import', 'deploy.apply'),     # tracks it: nothing on the host changes
    (('POST',), r'/api/deploy/backupjobs/take-over', 'deploy.apply'),  # and plans.edit, checked in the route: it writes a Moves plan
    (('POST',), r'/api/deploy/jobs/[^/]+/give-back', 'deploy.apply'),  # its cron lines and timers run it again
    (('POST',), r'/api/deploy/jobs/[^/]+/restore-test', 'plans.edit'),  # saves a change plan with a restore test of the job; deploying it asks again

    (_ANY, r'/api/git/(status|history|commit)', 'git.live'),
    (_WRITE, r'/api/git/sync', 'git.sync'),

    (READ, r'/api/(keys|access)', 'keys.view'),
    (READ, r'/api/enclave', 'keys.view'),                              # whether the key enclave is there, and its counts
    (_WRITE, r'/api/enclave(/.*)?', 'keys.manage'),                    # unlocking and locking it
    (READ, r'/api/agents', 'keys.view'),                               # the optional agent: which hosts have it switched on, and its state
    (READ, r'/api/agents/[^/]+/records', 'hosts.view'),                # what a host's agent reported, each row labelled as its claim
    (READ, r'/api/agents/([^/]+/setup|program/[^/]+)', 'keys.manage'),  # the setup of a monitoring-only host, run there by hand: public keys, and an enrolled agent's manifest signed again
    (_WRITE, r'/api/agents(/.*)?', 'keys.manage'),                     # switching it on, enrolling it (which pins a key) and removing it
    (READ, r'/api/keys/ssh-ca', 'keys.view'),                          # the SSH CA: its public key, who is given certificates, what was issued
    (READ, r'/api/keys/nebula(/.*)?', 'keys.view'),                    # Nebula CAs: public certs, issued hosts and revocation blocklist
    (('POST',), r'/api/keys/nebula/[^/]+/issue-to-host', 'keys.manage'),  # issues a Nebula cert to one host; the route also takes deploy.apply and hosts.view
    (('POST',), r'/api/keys/ssh-ca/plan', 'plans.edit'),               # saves a change plan and runs nothing. The rest of the CA is keys.manage, below
    (READ, r'/api/keys/secrets(/[^/]+/rotate)?', 'keys.view'),        # the secret store: names, kinds and where each went, never a value
    (('PUT',), r'/api/keys/secrets/[^/]+/policy', 'keys.manage'),      # what a secret may be released for: it is released once and sealed again
    (('POST',), r'/api/keys/secrets/[^/]+/send', 'keys.manage'),       # a secret written to one host; the route also takes deploy.apply, as rotating does
    (READ, r'/api/keys/platforms(/.*)?', 'keys.view'),                 # platform API connections: names, token IDs, certificates, the guide; never a token
    (READ, r'/api/keys/rotation', 'keys.manage'),                      # key rotation plan (host names filtered by hosts.view in the route)
    (_WRITE, r'/api/(keys|bindings)(/.*)?', 'keys.manage'),
    (_WRITE, r'/api/(hostkey|access/grant)(/.*)?', 'access.manage'),
    (('DELETE',), r'/api/hosts/[^/]+', 'hosts.retire'),

    # Security & Ransomware Defense
    (READ, r'/api/security/.*', 'security.view'),
    (('POST',), r'/api/security/report', 'deploy.apply'),       # sentinels report with a bearer token and no session
    (('POST',), r'/api/security/(incident/(brake|clean-room)|firewall/(airgap|vip)|worm/.*|events/\d+/ack)', 'security.emergency'),
    (_WRITE, r'/api/security/.*', 'security.manage'),

    (READ, r'/api/backups', 'backups.view'),
    (_WRITE, r'/api/backups(/.*)?', 'backups.manage'),
))
EVERYTHING = 'everything'    # what an unlisted route needs: only a role that holds the whole catalog


def required(method: str, path: str) -> str | None:
    """The permission a signed-in request needs, None for pages and the account's own routes. Default-deny: a new /api
    route nobody listed is open only to accounts holding every permission, until it gets a rule here."""
    if not path.startswith('/api/') or path in ANYONE:
        return None
    if any(method in methods and pattern.fullmatch(path) for methods, pattern in OWN_KEYS):
        return None
    for methods, pattern, perm in _RULES:
        if method in methods and pattern.fullmatch(path):
            return perm
    return EVERYTHING


_ALSO_ALLOW = {
    ('GET', '/api/roles'): ('roles.manage',),
    ('HEAD', '/api/roles'): ('roles.manage',),
    ('GET', '/api/setup/state'): ('accounts.manage',),
    ('HEAD', '/api/setup/state'): ('accounts.manage',),
    ('POST', '/api/setup/dismiss'): ('accounts.manage',),
}


def allows(held: frozenset[str], method: str, path: str) -> bool:
    need = required(method, path)
    if need is None:
        return True
    if need == EVERYTHING:
        return held >= ALL
    if need in held:
        return True
    return any(p in held for p in _ALSO_ALLOW.get((method, path), ()))
