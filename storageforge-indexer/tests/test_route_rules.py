"""Every route's rules in one table, so a new one has to say what it is (EQ-04). Walks the URL map, as test_every_route_is_listed
does for permissions. Docs: concepts rules 13 and 14."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import inspect
import re
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from flask_login import login_required

from storageforge_index import deploy, server, users
from storageforge_index.db import Database
from signin import sign_in

PW = 'a long enough password'

# Changes something, runs on a host or touches accounts and keys: asks for a second factor (a code from an authenticator app or a
# security key, checked by the sign-in service) given in the last 5 minutes. The name is from when it was the password.
FRESH_PASSWORD = {
    ('POST', '/api/files-index/tokens'),        # a read token for SF Files: every file name in its scope (filesindex.py)
    ('DELETE', '/api/files-index/tokens/<token_id>'),
    ('POST', '/api/console/sessions'),          # a shell on a host: the password again for each session
    ('POST', '/api/enclave/unlock'),            # the vault secret, typed by a person
    ('POST', '/api/enclave/lock'),
    ('POST', '/api/enclave/chain/accept'),      # taking a cut audit log as it is
    ('POST', '/api/enclave/stepup/enroll'),     # what the enclave will check a person by
    ('PUT', '/api/console/settings'),           # whether every session is recorded in full
    ('PUT', '/api/scans/signing'),                # whether unsigned scans are refused
    ('DELETE', '/api/scans/signing/<path:addr>'),  # forgetting a pinned key lets the next signer take its place
    ('PUT', '/api/hostlogs/netconsole/<host>'),    # whose name unsigned packets from an address and port are stored in
    ('DELETE', '/api/hostlogs/netconsole/<host>'),
    ('POST', '/api/devices'),
    ('DELETE', '/api/devices/<name>'),
    ('POST', '/api/devices/credentials'),
    ('DELETE', '/api/devices/credentials/<name>'),
    ('POST', '/api/devices/<name>/hostkey'),
    ('POST', '/api/devices/changes/<int:change_id>/apply'),
    ('POST', '/api/dsl/wg-psk'),                 # a WireGuard peer's preshared key, made in the vault (as the Keys page makes a secret)
    ('POST', '/api/devices/changes/<int:change_id>/confirm'),
    ('POST', '/api/netscan/settings'),
    ('POST', '/api/traffic/settings'),
    ('PUT', '/api/settings/features'),           # which parts of the web UI are on for everyone (features.py); audited
    ('PUT', '/api/settings/session'),            # how long a browser may go unused before it is signed out (users.idle_minutes); audited
    ('POST', '/api/remote/nodes'),
    ('POST', '/api/remote/nodes/<int:node_id>/adopt'),
    ('DELETE', '/api/remote/nodes/<int:node_id>'),
    ('POST', '/api/access/grant'),
    ('PUT', '/api/backups/target'),
    ('DELETE', '/api/bindings/<int:binding_id>'),
    ('POST', '/api/bindings'),                  # a binding can allow the console: a shell
    ('PUT', '/api/bindings/<int:binding_id>'),
    ('POST', '/api/deploy/access'),
    ('POST', '/api/hostusers'),                  # accounts and their passwords on every enrolled host
    ('PUT', '/api/hostusers/<name>'),
    ('DELETE', '/api/hostusers/<name>'),
    ('POST', '/api/hostusers/<name>/forget'),
    ('POST', '/api/hostusers/<name>/adopt'),      # takes over an account that was on a host before: hosts.command
    ('POST', '/api/hostusers/sync'),
    ('POST', '/api/hostusers/passwords'),
    ('POST', '/api/deploy/adopt'),
    ('POST', '/api/deploy/groups/<gid>/retry'),
    ('POST', '/api/deploy/jobs/<jid>/<any("run", "dryrun", "verify", "check", "pause", "resume", "cutover", "log", "snapshots", "dedupe", "status"):verb>'),
    ('POST', '/api/deploy/jobs/<jid>/restore'),
    ('POST', '/api/deploy/jobs/<jid>/retention'),
    ('POST', '/api/deploy/jobs/<jid>/edit'),
    ('POST', '/api/deploy/jobs/<jid>/forget'),
    ('POST', '/api/deploy/snapjobs/probe'),
    ('POST', '/api/deploy/snapjobs/import'),
    ('POST', '/api/deploy/snapjobs/snapper'),
    ('POST', '/api/deploy/backupjobs/probe'),
    ('POST', '/api/deploy/backupjobs/import'),
    ('POST', '/api/deploy/backupjobs/take-over'),
    ('POST', '/api/deploy/jobs/<jid>/give-back'),
    ('PUT', '/api/deploy/settings'),
    ('POST', '/api/deploy/start'),
    ('POST', '/api/git/sync'),
    ('POST', '/api/clamav/hosts/<host>/config'),
    ('POST', '/api/clamav/detections/<int:did>/quarantine'),
    ('POST', '/api/clamav/detections/<int:did>/restore'),
    ('POST', '/api/clamav/detections/<int:did>/ignore'),
    ('POST', '/api/hostkey/confirm'),
    ('POST', '/api/hosts/<name>/paths'),                    # where connections to a host go (hostpaths.py)
    ('DELETE', '/api/hosts/<name>/paths/<int:path_id>'),
    ('PUT', '/api/hosts/<name>/paths/order'),
    ('POST', '/api/hosts/<name>/paths/<int:path_id>/test'),  # logs in to the host with its scan key
    ('DELETE', '/api/hosts/<name>'),
    ('POST', '/api/hosts/<name>/preupdate/<sid>/tested'),   # says a rollback to a pre-update snapshot worked: deploy.destructive (preupdate.py)
    ('DELETE', '/api/keys/<name>'),
    ('POST', '/api/keys/install'),
    ('PUT', '/api/agents/<host>'),                # the per-host switch of the optional agent
    ('POST', '/api/agents/<host>/install'),       # sets it up on the host and pins its key
    ('POST', '/api/agents/<host>/setup-again'),   # the setup again in place on an enrolled agent: pins the controller's ML-DSA-87 key there
    ('POST', '/api/agents/<host>/<any("start", "stop", "restart", "status", "check"):verb>'),     # check: wipe and stop from outside
    ('DELETE', '/api/agents/<host>'),
    ('POST', '/api/agents/<host>/plugins'),       # which signed plugins a host's agent runs; privileges need agent.privilege too
    ('POST', '/api/agents/<host>/mldsa/accept'),  # take an agent's ML-DSA-87 key that changed; agent.privilege too
    ('POST', '/api/agents/monitoring'),           # a monitoring-only host: storageforge-agentctl the only way in
    ('POST', '/api/agents/<host>/adopt'),         # pins the host key an admin pasted and enrolls its agent; takes agent.privilege too
    ('POST', '/api/keys/ssh-ca'),                 # makes the SSH CA
    ('PUT', '/api/keys/ssh-ca/hosts/<host>'),     # whether StorageForge logs in to a host with certificates
    ('POST', '/api/keys/ssh-ca/hosts/<host>/certificate'),
    ('POST', '/api/keys/ssh-ca/user-certificate'),
    ('POST', '/api/keys/ssh-ca/certificates/<int:serial>/revoke'),
    ('POST', '/api/keys/nebula'),
    ('POST', '/api/keys/nebula/<ca>/issue'),
    ('POST', '/api/keys/nebula/<ca>/revoke'),
    ('POST', '/api/keys/secrets'),                # makes a secret, and shows its value this once
    ('POST', '/api/keys/secrets/<name>/rotate'),  # a signed run on every host the secret went to
    ('PUT', '/api/keys/secrets/<name>/policy'),   # says how the next rotation makes the value
    ('POST', '/api/keys/secrets/<name>/send'),    # a signed run that writes the secret on a host
    ('DELETE', '/api/keys/secrets/<name>'),
    ('POST', '/api/keys/platforms'),                         # takes a platform token into the vault
    ('POST', '/api/keys/platforms/<int:conn_id>/certificate'),  # which certificate the token may be sent to
    ('PUT', '/api/keys/platforms/<int:conn_id>/actions'),       # what StorageForge may change on the platform
    ('DELETE', '/api/keys/platforms/<int:conn_id>'),
    ('POST', '/api/keys/platforms/<int:conn_id>/token'),         # a new token, checked against the platform before the old one is dropped
    ('POST', '/api/toolbox/catalog/custom'),                 # a custom entry is root on the host by another name
    ('DELETE', '/api/toolbox/catalog/custom/<tool>'),
    ('POST', '/api/toolbox/catalog/sign'),                   # attaches a signature made on the operator's machine, after checking it
    ('POST', '/api/toolbox/catalog/update'),                 # an update of the official catalog, signed by the release key
    ('POST', '/api/toolbox/signers'),                        # whose signature makes a custom entry signed
    ('DELETE', '/api/toolbox/signers/<name>'),
    ('POST', '/api/roles'),
    ('DELETE', '/api/roles/<name>'),
    ('PUT', '/api/roles/<name>'),
    ('PUT', '/api/roles/groups'),                # which sign-in groups give which role
    ('POST', '/api/scheduler/schedules'),
    ('DELETE', '/api/scheduler/schedules/<int:schedule_id>'),
    ('PUT', '/api/scheduler/schedules/<int:schedule_id>'),
    ('POST', '/api/scheduler/schedules/<int:schedule_id>/pause'),
    ('POST', '/api/scheduler/schedules/<int:schedule_id>/run'),
    ('POST', '/api/scheduler/schedules/<int:schedule_id>/token'),
    ('DELETE', '/api/users/<name>'),
    ('PUT', '/api/users/<name>'),
    ('POST', '/api/security/events/<int:event_id>/ack'),
    ('POST', '/api/security/measure'),
    ('POST', '/api/security/webauthn/register/begin'),
    ('POST', '/api/security/webauthn/register/finish'),
    ('POST', '/api/security/waivers'),
    ('POST', '/api/security/profiles'),
    ('POST', '/api/security/compliance/reconverge/auto'),    # whether a drift stages plans by itself
    ('POST', '/api/security/integrity/aide/watch'),
    ('POST', '/api/security/worm/policies'),
    ('POST', '/api/security/worm/policies/apply'),
    ('POST', '/api/security/worm/freeze'),
    ('POST', '/api/security/worm/preview'),
    ('POST', '/api/security/mac/identity/deploy'),
    ('POST', '/api/security/mac/noise'),
    ('POST', '/api/security/mac/context'),
    ('POST', '/api/security/firewall/tiers'),
    ('POST', '/api/security/firewall/reconcile'),
    ('POST', '/api/security/behavior/thresholds'),
    ('POST', '/api/security/behavior/filters'),
    ('POST', '/api/security/behavior/falco'),
    ('POST', '/api/security/behavior/yara'),
    ('POST', '/api/security/behavior/yara/rules'),
    ('POST', '/api/security/malware/preview'),
    ('POST', '/api/security/playbooks'),
    ('POST', '/api/security/packages/check'),
    ('POST', '/api/security/packages/bundle'),
    ('POST', '/api/security/incident/clean-room/sweep'),
    ('POST', '/api/security/threats/kill'),
    ('DELETE', '/api/security/webauthn/<int:key_id>'),
    ('DELETE', '/api/security/waivers/<int:waiver_id>'),
    ('DELETE', '/api/security/profiles/<int:profile_id>'),
    ('DELETE', '/api/security/worm/policies/<int:policy_id>'),
    ('DELETE', '/api/security/behavior/yara/rules/<int:rule_id>'),
    ('DELETE', '/api/security/playbooks/<int:playbook_id>'),
    ('POST', '/api/security/playbooks/runs/<int:run_id>'),
    ('POST', '/api/infra/measure'),
    ('POST', '/api/infra/settings'),
    ('POST', '/api/sfnet'),
    ('POST', '/api/sfnet/members'),
    ('POST', '/api/sfnet/members/remove'),
    ('POST', '/api/sfnet/members/rotate'),
    ('POST', '/api/sfnet/controller'),
    ('POST', '/api/sfnet/controller/apply'),
    ('POST', '/api/sfnet/psk'),
    ('POST', '/api/ring/measure'),              # whether every member runs the path probe
    ('POST', '/api/ring/member'),               # a member's relay role and failure domain
    ('POST', '/api/lockdown/<host>'),           # a host's locked ports, exemptions and break-glass record
    ('POST', '/api/lockdown/<host>/ack'),       # a typed acknowledgement that lets a host with one path be planned
    ('POST', '/api/lockdown/<host>/fix'),       # a dependant's fix: an exemption, a move or an API connection over the private network
    ('POST', '/api/lockdown/plan'),             # saves a plan and runs nothing, but asks as every plan that fences administration does
    ('POST', '/api/lockdown/settings'),         # which machine runs the controller
    ('POST', '/api/lockdown/ui-start'),         # the controller's own UI: the window the link locks it for
    ('POST', '/api/lockdown/ui-confirm'),       # keeps that lock, from an operator device over the private network only
    ('POST', '/api/lockdown/ui-off'),
    ('POST', '/api/sfnet/gateways'),            # management gateways: a subnet carried to the operators and the controller
    ('POST', '/api/sfnet/gateways/remove'),
    ('POST', '/api/sfnet/gateways/failover'),
    ('POST', '/api/sfnet/gateways/bmc'),
    ('POST', '/api/sfnet/gateways/plan'),
    ('POST', '/api/devices/<name>/service-from'),  # ros-service-from: who may reach a router's services
    ('POST', '/api/sfnet/devices'),                        # an operator device: its addresses, hubs and key
    ('POST', '/api/sfnet/devices/<int:device_id>/revoke'),
    ('POST', '/api/sfnet/devices/<int:device_id>/profile'),   # carries the pair's preshared key
    ('POST', '/api/sfnet/devices/plan'),                   # the hubs' forward rules, under a rollback timer
    ('PUT', '/api/crypto/ssh/policy'),           # strict or prefer for every SSH connection
    ('POST', '/api/crypto/ssh/exceptions'),      # classical key exchange for one machine
    ('DELETE', '/api/crypto/ssh/exceptions/<kind>/<name>'),
    ('POST', '/api/crypto/ssh/acknowledge'),     # drops what is stale of what a host's scripts allow (pqallow)
    ('POST', '/api/sfnet/directory'),
    ('PUT', '/api/access-rules/lists/<name>'),          # a rule list, which every rule naming it follows at the next plan
    ('DELETE', '/api/access-rules/lists/<name>'),
    ('PUT', '/api/access-rules/rules/<scope>'),         # a scope's rules: what the next plan lets in
    ('POST', '/api/keys/rotation'),
    ('POST', '/api/keys/nebula/<ca>/rotate'),
    ('POST', '/api/keys/nebula/<ca>/issue-to-host'),
    ('DELETE', '/api/keys/nebula/<ca>'),
    ('POST', '/api/map/placeholders/<path:node_id>/promote'),
    ('POST', '/api/map/manual'),
    ('DELETE', '/api/map/manual/<int:manual_id>'),
    ('POST', '/api/security/worm/hold'),
    ('POST', '/api/security/worm/release'),
    ('POST', '/api/security/worm/quorum/approve'),
    ('POST', '/api/security/worm/abort'),
    ('POST', '/api/security/worm/break-glass'),
    ('POST', '/api/security/worm/break-glass/key'),
    ('POST', '/api/security/worm/cool-off'),
    ('POST', '/api/security/worm/clock/clear'),
    ('POST', '/api/security/sentinel'),
    ('POST', '/api/security/canaries/test'),
    ('POST', '/api/security/mac/remediate'),
    ('POST', '/api/security/firewall/quarantine'),
    ('DELETE', '/api/security/firewall/quarantine/<path:ip>'),
    ('POST', '/api/security/firewall/vip'),
    ('POST', '/api/security/firewall/airgap'),
    ('POST', '/api/security/behavior/entropy'),
    ('POST', '/api/security/behavior/diff-scan'),
    ('POST', '/api/security/integrity/run'),
    ('POST', '/api/security/compliance/init'),
    ('POST', '/api/security/incident/brake'),
    ('POST', '/api/security/incident/clean-room'),
    ('POST', '/api/edge/adopt'),                 # pins an edge controller and trusts this controller's key there
    ('POST', '/api/edge/certificate'),           # accepts the edge controller's new certificate
    ('POST', '/api/setup/invites'),              # new accounts, each with a one-time link (invites.py)
    ('POST', '/api/setup/invites/<name>/renew'),
    ('POST', '/api/setup/invites/<name>/revoke'),
    ('POST', '/api/setup/tls'),                  # a request to the signer: a new certificate, or a new authority devices must install
    ('POST', '/api/setup/servers/keys'),         # servers in bulk (hostbatch.py): their SSH keys fetched for a person to confirm
    ('POST', '/api/setup/servers/connect'),      # keys installed with the servers' passwords, host keys confirmed, scans queued
    ('POST', '/api/setup/servers/<batch_id>/retry'),
}
# The invite link's own routes: no sign-in, as the person has no account yet. The token is the key; they are rate-limited per address
# and audited (invite.view, invite.password, invite.fail). With UNSIGNED_WRITES, the only writes that answer without a sign-in.
PUBLIC_INVITE = {
    ('POST', '/invite/<token>/password'),
}
# Reads that show a secret for a moment: a fresh second factor, as a write would, a limit and an audit row (never the secret)
FRESH_READS = {
    ('GET', '/api/setup/codes'),                 # a person's confirmation code from the sign-in service (codecatch.py)
}
# Writes that answered without a sign-in before the invites: a host's report with its own bearer token, SF Files' with its own,
# and signing out (which ends what session there is, none).
UNSIGNED_WRITES = {
    ('POST', '/api/logout'),
}
# No fresh password: plans that only sit in the database, reads over SSH or signed read-only probes, or the sign-in routes themselves.
NO_FRESH_PASSWORD = {
    ('POST', '/api/files-index/v1/refresh'),     # SF Files' write-back: a bearer token, no session, so no password to ask for
    ('POST', '/api/session/alive'),              # a person is here: the idle sign-out counts again from now (it only ever ends sooner without it)
    ('POST', '/api/routecode'),                  # this session's route key again: it takes the password in its body, not the fresh-password rule
    ('PUT', '/api/desktop/profiles/<name>'),         # a profile sits in the database; the plan step that writes it to a host is run like any other
    ('DELETE', '/api/desktop/profiles/<name>'),
    ('POST', '/api/desktop/render'),              # a profile in, the text of a configuration out
    ('POST', '/api/os-install/plan'),             # saves plans and runs nothing
    ('POST', '/api/sfnet/plan'),                  # saves a plan and runs nothing
    ('POST', '/api/edge/plan'),                   # likewise: the edge deploy wizard's plan
    ('POST', '/api/edge/refresh'),                # one signed read of the edge controller's status
    ('POST', '/api/edge/offered'),                # the certificate an address presents, with nothing sent but the handshake
    ('POST', '/api/edge/check'),                  # the wizard's answers checked: reads only, saves nothing
    ('POST', '/api/edge/setup-status/mark'),      # a checklist item ticked: a setting, nothing run
    ('POST', '/api/edge/setup-status/check'),     # one HTTPS request to the first resource's own name
    ('POST', '/api/sfnet/directory/plan'),        # likewise
    ('POST', '/api/sfnet/rules/plan'),            # likewise: the default deny on each member, loaded when the plan is deployed
    ('POST', '/api/access-rules/evaluate'),             # a what-if against the rules: reads only
    ('POST', '/api/enclave/stepup'),              # the password itself, checked inside the key enclave: it is the step-up
    ('POST', '/api/enclave/stepup/begin'),        # a challenge for a security key
    ('POST', '/api/keys/ssh-ca/plan'),            # likewise
    ('POST', '/api/devices/<name>/read'),        # reads, as a scan does, through the account bound for reading
    ('POST', '/api/keys/platforms/<int:conn_id>/read'),  # reads a platform through its API with the token it was given; changes nothing there
    ('POST', '/api/keys/platforms/<int:conn_id>/token/previous'),  # only stops a reminder that the replaced token still works on the platform
    ('POST', '/api/devices/<name>/report'),      # saves what an apply would do. The apply asks
    ('POST', '/api/hostlogs/rules'),             # a log rule decides what raises a notification: it changes nothing on a host
    ('PUT', '/api/hostlogs/rules/<int:rule_id>'),
    ('DELETE', '/api/hostlogs/rules/<int:rule_id>'),     # not a built-in one: those are turned off
    ('POST', '/api/notifications/ack/<path:key>'),       # a name and a note on a notification
    ('POST', '/api/notifications/snooze/<path:key>'),    # refused for what cannot be ignored, whoever asks
    ('DELETE', '/api/notifications/ack/<path:key>'),
    ('DELETE', '/api/notifications/snooze/<path:key>'),
    ('POST', '/api/notifications/mutes'),
    ('DELETE', '/api/notifications/mutes/<int:mute_id>'),
    ('POST', '/api/notifications/fix/<path:key>'),       # saves a change plan, as /api/changes does. Deploying it asks
    ('POST', '/api/notifications/undo/<int:plan_id>'),
    ('POST', '/api/dsl/compile'),
    ('POST', '/api/dsl/whatif'),
    ('POST', '/api/dsl/stage'),                  # a plan in the database, as /api/map/stage is
    ('POST', '/api/netscan/run'),                # only of ranges someone named behind a fresh password
    ('POST', '/api/security/evidence'),
    ('POST', '/api/security/webauthn/assert/begin'),
    ('POST', '/api/security/webauthn/assert/finish'),
    ('POST', '/api/security/compliance/reconverge'),
    ('POST', '/api/security/integrity/stage'),
    ('POST', '/api/security/worm/preview/stage'),
    ('POST', '/api/security/mac/context/stage'),
    ('POST', '/api/security/mac/apparmor/stage'),
    ('POST', '/api/security/behavior/falco/simulate'),
    ('POST', '/api/security/firewall/shares/stage'),
    ('POST', '/api/security/dash'),
    ('DELETE', '/api/security/dash/<int:dash_id>'),
    ('POST', '/api/map/views'),
    ('PUT', '/api/netmap/layout'),                   # the network map's shared drawing: where cards sit, links drawn, hidden and named; nothing reaches a device
    ('POST', '/api/netmap/layout/reset'),
    ('POST', '/api/netmap/nodes'),
    ('PUT', '/api/netmap/nodes/<nid>'),
    ('DELETE', '/api/netmap/nodes/<nid>'),
    ('POST', '/api/netmap/links'),
    ('PUT', '/api/netmap/links/<lid>'),
    ('DELETE', '/api/netmap/links/<lid>'),
    ('POST', '/api/netmap/hidden'),
    ('DELETE', '/api/netmap/hidden'),
    ('PUT', '/api/netmap/neighbours/<nid>'),
    ('PUT', '/api/map/views/defaults'),
    ('DELETE', '/api/map/views/<int:view_id>'),
    ('POST', '/api/map/whatif'),
    ('POST', '/api/map/stage'),
    ('POST', '/api/map/annotations'),
    ('DELETE', '/api/map/annotations/<int:note_id>'),
    ('PUT', '/api/datacenter/locations/<name>'),     # where a machine stands and a note: typed text in the database, as a map annotation
    ('DELETE', '/api/datacenter/locations/<name>'),
    ('POST', '/api/map/designs'),
    ('DELETE', '/api/map/designs/<int:design_id>'),
    ('POST', '/api/map/designs/<int:design_id>/stage'),
    ('POST', '/api/clamav/hosts/<host>/collect'),
    ('POST', '/api/backups'),
    ('POST', '/api/version/check'),                # checks for a newer StorageForge release through tlspeers; changes nothing on a host
    ('PUT', '/api/settings/branding'),             # the display name, logo and favicon the pages show (white label); nothing on a host, audited
    ('POST', '/api/changes'),
    ('DELETE', '/api/changes/<int:plan_id>'),
    ('PUT', '/api/changes/<int:plan_id>'),
    ('POST', '/api/changes/<int:plan_id>/ran'),
    ('POST', '/api/changes/check'),
    ('POST', '/api/clone/preview'),                # reads the index only
    ('POST', '/api/clone'),                        # saves plans, as /api/changes does: running them is what asks
    ('POST', '/api/clone/cutover'),                # saves the migration cutover plan in changes
    ('POST', '/api/clone/image'),                  # saves the disk-image capture plan in changes
    ('POST', '/api/vm/copy/preview'),              # reads the index only
    ('POST', '/api/vm/copy'),                      # saves a plan, as /api/changes does: deploying it is what asks
    ('POST', '/api/console/sessions/<sid>/input'),    # typing into a session already opened with the password
    ('POST', '/api/console/sessions/<sid>/resize'),
    ('DELETE', '/api/console/sessions/<sid>'),        # closing a session of your own
    ('PUT', '/api/vm/specs/<name>'),               # a VM spec only fills a step's empty fields when a plan is saved: nothing runs
    ('DELETE', '/api/vm/specs/<name>'),
    ('PUT', '/api/cloudinit/templates/<name>'),    # a template only shapes a VM step when a plan is saved: nothing runs
    ('DELETE', '/api/cloudinit/templates/<name>'),
    ('POST', '/api/cloudinit/render'),             # reads only, saves nothing
    ('POST', '/api/cloudinit/from-step'),          # reads a step's values, saves nothing
    ('POST', '/api/workloads/captures'),          # adopting a workload saves its capture in the database: nothing runs on a host
    ('DELETE', '/api/workloads/captures/<int:cid>'),
    ('POST', '/api/toolbox/stage'),               # saves a plan, as /api/changes does; accepting an unsigned entry asks for the password in the route
    ('POST', '/api/toolbox/bundles'),             # saves a bundle definition; nothing runs on a host
    ('DELETE', '/api/toolbox/bundles/<bundle_id>'),
    ('POST', '/api/toolbox/bundles/preview'),     # builds a bundle plan and saves nothing
    ('POST', '/api/toolbox/bundles/stage'),       # saves a bundle plan; accepting an unsigned entry asks for the password in the route
    ('POST', '/api/toolbox/bundles/remove'),      # saves a reverse-order removal plan
    ('PUT', '/api/toolbox/profiles/<role>'),      # configures role default tool set; nothing runs until staged & deployed
    ('PUT', '/api/toolbox/profiles/host/<host>'),
    ('POST', '/api/toolbox/profiles/host/<host>/stage'),
    ('POST', '/api/toolbox/<host>/<tool>/actions/<action>'),     # an adapter action, saved as a plan
    ('PUT', '/api/toolbox/overrides/<host>/<tool>'),  # an override is read when an install is staged; the plan it goes into is deployed like any other
    ('POST', '/api/toolbox/preview'),             # builds a plan and saves nothing
    ('POST', '/api/toolbox/catalog/validate'),    # checks an entry and saves nothing
    ('POST', '/api/deploy/check'),
    ('POST', '/api/deploy/groups/<gid>/cancel'),
    ('POST', '/api/deploy/jobs/refresh'),
    ('POST', '/api/deploy/jobs/<jid>/browse'),
    ('POST', '/api/deploy/jobs/<jid>/restore-test'),     # saves a change plan with a restore test of the job, as a Toolbox action does
    ('POST', '/api/deploy/settings/test'),
    ('POST', '/api/deploy/setup-script'),
    ('PUT', '/api/files/ignore'),
    ('POST', '/api/git/commit'),
    ('POST', '/api/git/history'),
    ('PUT', '/api/git/ignore'),
    ('POST', '/api/git/status'),
    ('POST', '/api/git/survey'),
    ('PUT', '/api/hosts/<name>/schedule'),
    ('PUT', '/api/hosts/<name>/preupdate'),       # the pre-update snapshot policy, saved as a plan: the preupdate deploy (deploy.apply) asks
    ('POST', '/api/jobs/report'),
    ('POST', '/api/jobs/state'),
    ('POST', '/api/keys'),
    ('POST', '/api/logout'),
    ('POST', '/api/copies/sync'),                # saves a Moves plan with one mirror step, as /api/moves does. Deploying it asks
    ('POST', '/api/copies/dismiss'),             # what is suggested, as PUT /api/files/ignore is what is shown: nothing on a host
    ('POST', '/api/setup/dismiss'),              # whether the Setup page opens for this person at sign-in: their own preference, nothing else
    ('POST', '/api/moves'),
    ('DELETE', '/api/moves/<int:plan_id>'),
    ('PUT', '/api/moves/<int:plan_id>'),
    ('POST', '/api/moves/<int:plan_id>/copy'),
    ('POST', '/api/moves/check'),
    ('POST', '/api/planner/changes'),
    ('PUT', '/api/planner/design'),
    ('PUT', '/api/planner/infrastructure'),     # a design's networks, workloads and firewall, as the storage design above
    ('PUT', '/api/planner/example'),
    ('PUT', '/api/planner/offsite'),
    ('POST', '/api/planner/versions'),           # a copy of a design in the database, as PUT /api/planner/design is one of the saved design
    ('POST', '/api/planner/versions/compare'),
    ('POST', '/api/planner/versions/restore'),   # what a Save design does, and the design it replaces is kept first
    ('DELETE', '/api/planner/versions/<int:vid>'),
    ('POST', '/api/reauth'),                     # what makes a sign-in fresh: a second factor, checked by the sign-in service
    ('POST', '/api/reauth/webauthn'),            # the sign-in service's challenge for a security key, for the line above
    ('POST', '/api/scan'),
    ('POST', '/api/scan/all'),
    ('POST', '/api/crypto/ssh/probe'),            # reads a server's key exchange offer before any login: it never logs in
    ('POST', '/api/scheduler/report'),
    ('POST', '/api/scheduler/schedules/<int:schedule_id>/verify'),
    ('DELETE', '/api/shares'),
    ('POST', '/api/shares'),
    ('POST', '/api/shares/validate'),
    ('POST', '/api/shares/old'),                 # queues an old share's removal in the design, as DELETE /api/shares; deploying asks
    ('DELETE', '/api/shares/old'),
    ('POST', '/api/tasks'),
    ('DELETE', '/api/tasks/<int:task_id>'),
    ('PUT', '/api/tasks/<int:task_id>'),
    ('POST', '/api/tasks/check'),
    ('POST', '/api/tasks/script'),
    ('POST', '/api/security/report'),
}
# Writes no audit row in its own view, and why that is fine. Anything else must call audit() or git_call().
AUDITED_ELSEWHERE = {
    'api_host_path_test': 'hostpaths.test writes host.path.test, with the key that logged in',
    'api_console_input': 'the session is: console.open and console.close, and every keystroke in the recording when it is on',
    'api_console_resize': 'part of the session, and of its recording',
    'api_console_close': 'console.close, written as the session ends',
    'api_deploy_access': 'deploy.enroll writes deploy.setup',
    'api_agent_install': 'sfagent.install writes agent.enroll and agent.apply, or agent.install when it failed',
    'api_agent_remove': 'sfagent.remove writes agent.remove',
    'api_deploy_adopt': 'deploy.adopt goes through deploy.run',
    'api_deploy_check': 'a signed probe: deploy.run writes the row',
    'api_deploy_job_action': 'jobs.action goes through deploy.run',
    'api_deploy_jobs_refresh': 'jobs.refresh_status goes through deploy.run (or records skipped hosts when none are ready)',
    'api_deploy_job_browse': 'jobs.browse goes through deploy.run',
    'api_deploy_job_restore': 'jobs.restore goes through deploy.run',
    'api_roles': 'save_role writes role.add',
    'api_remote_nodes': 'remotes.add writes remote.add',
    'api_remote_adopt': 'deploy.adopt goes through deploy.run',
    'api_remote_revoke': 'remotes.revoke writes remote.revoke',
    'api_setup_invites': 'invites.create writes invite.create through the audit it is given, for each person made',
    'api_setup_invite_renew': 'invites.renew writes invite.renew through the audit it is given',
    'api_setup_invite_revoke': 'invites.revoke writes invite.revoke through the audit it is given',
}
NOT_AUDITED = {
    'api_dsl_compile': 'reads only: text in, text out',
    'api_edge_offered': 'reads only: the certificate an address presents, nothing sent but the handshake',
    'api_edge_check': 'reads only: the wizard\'s answers checked against the index, nothing saved',
    'api_netmap_layout': 'moving a card on the network map: saved as it is dragged, a row each time would bury the log',
    'api_desktop_render': 'reads only: a profile in, the text of a configuration out',
    'api_dsl_whatif': 'reads only: rules against a copy of the facts',
    'api_accessrules_evaluate': 'reads only: a packet or request against the access rules',
    'api_falco_simulate': 'reads only: simulates Falco YAML rules against recorded events',
    'api_map_whatif': 'reads only: a draft plan against a copy of the facts',
    'api_logout': 'the session simply ends (signed_in audits web.login; the sign-in service has its own log of sign-outs)',
    'api_reauth_webauthn': 'asks the sign-in service for a challenge and changes nothing',
    'api_session_alive': 'a person is here: input on the page, every 30 s at most; a row each time would bury the log (web.idle_signout is audited)',
    'api_jobs_report': 'recorded as a job run',
    'api_jobs_state': 'a progress line that the next one replaces; the run itself is recorded',
    'api_scheduler_report': 'recorded as a schedule run',
    'api_security_report': 'recorded as security events',
    'api_moves_check': 'compares with the index and saves nothing',
    'api_changes_check': 'compares with the index and saves nothing',
    'api_clone_preview': 'builds plans from the index and saves nothing',
    'api_vm_copy_preview': 'builds a plan from the index and saves nothing',
    'api_tasks_check': 'compares with the index and saves nothing',
    'api_shares_validate': 'compares with the index and saves nothing',
    'api_planner_changes': 'compares with the index and saves nothing',
    'api_planner_version_compare': 'compares two designs and saves nothing',
    'api_cloudinit_render': 'reads only: the files a template would give, saves nothing',
    'api_cloudinit_from_step': 'reads only: a template body from a step\'s values, saves nothing',
    'api_toolbox_preview': 'builds a plan from the catalog and saves nothing',
    'api_toolbox_bundle_preview': 'builds a bundle plan from the catalog and saves nothing',
    'api_toolbox_validate': 'checks an entry against the schema and saves nothing',
}


class RouteRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = Database(f'sqlite:///{cls.tmp.name}/idx.db')
        conn = cls.db.connect()
        cls.db.migrate(conn)
        users.create(conn, 'root', PW, 'admin')
        conn.close()
        cls.web = server.create_app(server.App(cls.db), 's' * 48)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def writes(self):
        for rule in self.web.url_map.iter_rules():
            if rule.rule.startswith('/api/'):
                for method in sorted(rule.methods - {'OPTIONS', 'HEAD', 'GET'}):
                    yield method, rule

    def test_every_write_route_is_in_the_table(self):
        seen = {(m, r.rule) for m, r in self.writes()}
        self.assertEqual(seen - FRESH_PASSWORD - NO_FRESH_PASSWORD, set(), 'say whether a new route needs a fresh password')
        self.assertEqual((FRESH_PASSWORD | NO_FRESH_PASSWORD) - seen, set(), 'this route is gone: take it out of the table')
        self.assertEqual(FRESH_PASSWORD & NO_FRESH_PASSWORD, set())

    def test_only_the_listed_writes_answer_without_a_sign_in(self):
        """Every write route, anywhere, called with no sign-in: what does not answer 401 is listed above, and what is listed does not."""
        c = self.web.test_client()
        open_ = set()
        for rule in self.web.url_map.iter_rules():
            for method in sorted(rule.methods - {'OPTIONS', 'HEAD', 'GET'}):
                path = re.sub(r'<int:\w+>', '1', rule.rule)
                path = re.sub(r'<any\(([^)]*)\):\w+>', lambda m: m[1].split(',')[0].strip(' "'), path)
                path = re.sub(r'<[^>]+>', 'x', path)
                if c.open(path, method=method, json={}).status_code != 401:
                    open_.add((method, rule.rule))
        self.assertEqual(open_, PUBLIC_INVITE | UNSIGNED_WRITES)

    def test_the_table_is_what_the_routes_do(self):
        for method, rule in self.writes():
            path = re.sub(r'<int:\w+>', '1', rule.rule)
            path = re.sub(r'<any\(([^)]*)\):\w+>', lambda m: m[1].split(',')[0].strip(' "'), path)
            path = re.sub(r'<[^>]+>', 'x', path)
            c = self.web.test_client()
            self.assertEqual(sign_in(c, 'root').status_code, 200)
            with c.session_transaction() as s:
                s['auth_at'] = 0
            r = c.open(path, method=method, json={})
            asked = (r.get_json(silent=True) or {}).get('reauth') is True
            self.assertEqual((method, rule.rule, asked), (method, rule.rule, (method, rule.rule) in FRESH_PASSWORD))

    def test_the_reads_that_show_a_secret_ask_for_a_fresh_second_factor(self):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, 'root').status_code, 200)
        with c.session_transaction() as s:
            s['auth_at'] = 0
        for method, path in sorted(FRESH_READS):
            r = c.open(path, method=method)
            self.assertEqual((path, r.status_code, (r.get_json(silent=True) or {}).get('reauth')), (path, 403, True))
            view = self.web.view_functions[self.web.url_map.bind('localhost').match(path, method=method)[0]]
            self.assertRegex(inspect.getsource(inspect.unwrap(view)), r'audit\(', path)

    def test_reading_accounts_asks_no_fresh_password(self):
        """Opening Audit read these lists and asked for the password, and Cancel still showed the panel: reads now pass."""
        c = self.web.test_client()
        self.assertEqual(sign_in(c, 'root').status_code, 200)
        with c.session_transaction() as s:
            s['auth_at'] = 0
        for path in ('/api/users', '/api/roles'):
            self.assertEqual(c.get(path).status_code, 200, path)
        self.assertTrue(c.delete('/api/users/someone').get_json().get('reauth'))

    def test_every_write_is_audited_or_says_why_not(self):
        for method, rule in self.writes():
            view = self.web.view_functions[rule.endpoint]
            name = rule.endpoint
            if name in AUDITED_ELSEWHERE or name in NOT_AUDITED or name in ('api_login',):
                continue
            src = inspect.getsource(inspect.unwrap(view))
            self.assertRegex(src, r'audit\(|git_call\(|save_role\(', f'{method} {rule.rule}: add an audit row, or a reason to the table')

    def gets_reaching_a_host(self, web):
        """Calls every GET-only route as an admin, with a host it could reach, and notes what tries to: a signed run, or any ssh at
        all. Actually calling them sees through helpers, which reading a view's own source cannot. Only this thread counts: the
        app's background loops measure hosts by themselves."""
        host = 'walkhost'
        conn = self.db.connect()
        conn.execute(f"""INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json, last_scanned_at) VALUES (:n, :n, 'scan', '{{}}', {self.db.ts(':t')})
                         ON CONFLICT (hostname) DO NOTHING""", {'n': host, 't': 1600000000})
        deploy.set_access(conn, host, 'ready', '', 'test')
        conn.close()
        here, reached, real_popen = threading.current_thread(), [], subprocess.Popen

        class Spy(real_popen):
            def __init__(self, args, *a, **k):
                if threading.current_thread() is here and isinstance(args, (list, tuple)) and args and args[0] == 'ssh':
                    reached.append(current[0])
                super().__init__(args, *a, **k)

        def signed(*_a, **_k):
            if threading.current_thread() is here:
                reached.append(current[0])
            return {'run_id': 1, 'group_id': 'g', 'host': host, 'status': 'ok', 'exit_code': 0, 'output': ''}
        current = [None]
        c = web.test_client()
        self.assertEqual(sign_in(c, 'root').status_code, 200)
        q = {'host': host, 'from': host, 'to': host, 'port': '445', 'src': 'x', 'dst': 'y', 'rel': 'z', 'path': '/', 'q': 'x'}
        with mock.patch.object(subprocess, 'Popen', Spy), mock.patch.object(deploy, 'run', signed), mock.patch.object(deploy, 'raw', signed):
            for rule in web.url_map.iter_rules():
                if not rule.rule.startswith('/api/') or rule.methods - {'GET', 'HEAD', 'OPTIONS'}:
                    continue                      # shared with a write: the write is what runs
                current[0] = rule.rule
                path = re.sub(r'<int:\w+>', '1', rule.rule)
                path = re.sub(r'<any\(([^)]*)\):\w+>', lambda m: m[1].split(',')[0].strip(' "'), path)
                c.get(re.sub(r'<[^>]+>', host, path), query_string=q)
        return reached

    def test_no_get_runs_on_a_host(self):
        self.assertEqual(self.gets_reaching_a_host(self.web), [], 'make it a POST')

    def test_the_walk_catches_a_get_that_reaches_a_host_through_a_helper(self):
        """Otherwise the test above could pass by seeing nothing."""
        web = server.create_app(server.App(self.db), 's' * 48)

        def helper():
            return deploy.run(self.db, 'walkhost', 'true', kind='test')

        @web.get('/api/planted')
        @login_required
        def planted():
            helper()
            return {}
        self.assertEqual(self.gets_reaching_a_host(web), ['/api/planted'])
