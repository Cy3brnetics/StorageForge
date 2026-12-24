"""The three blocks of the unit suite, so a change can be checked in a minute and the whole suite still runs before a merge. tests/run.py runs them.

    light    pure Python against a temporary database: parsers, compilers, scripts as text, the API through Flask's test client. Seconds per module.
    medium   local tools and longer API walks: bash running the generated scripts, telnet and console sessions, the scheduler's runner, nft and iptables in check mode.
    heavy    real servers and real time: Chromium through Playwright, sshd, Docker, the sentinel and its decoys, key rotation, scans end to end.

A class not named below is light. A class is named by 'module.Class', and test_blocks.py fails when a name here no longer exists, so a renamed class
can't drop out of its block without anyone seeing. The random tests (test_props_*.py) are light: they run a small fixed set of examples every time,
and `run.py deep` runs them again with many more examples and a fresh seed.

Timings that put a class here, on one core of the owner's machine on 2026-11-16, are in tests/README.md.
"""

HEAVY = {
    # Chromium through Playwright
    'test_browser_copies.BrowserCopies',
    'test_browser_moves.BrowserMoves',
    'test_browser_drafts.BrowserDrafts',
    'test_browser_enclave.BrowserEnclave',
    'test_browser_logs.BrowserLogs',
    'test_browser_features.BrowserFeatures',
    'test_browser_logs_monitor.BrowserLogsMonitor',
    'test_browser_i18n.BrowserI18n',
    'test_browser_datacenter.BrowserDatacenter',
    'test_browser_notifications.BrowserNotifications',
    'test_browser_osinstall.BrowserOsInstall',
    'test_browser_map_whatif.MapWhatIfBrowser',
    'test_browser_planner_versions.PlannerVersions',
    'test_browser_polish.BrowserPolish',
    'test_browser_sfnet.BrowserSfnet',
    'test_lockdown.InTheBrowser',
    'test_browser_smoke.BrowserSmoke',
    'test_browser_workloads.BrowserWorkloads',
    'test_browser_oldshares.BrowserOldShares',
    'test_sshcerts.BrowserSshCa',
    'test_secretstore.BrowserSecrets',
    'test_browser_platforms.BrowserPlatforms',
    'test_browser_toolbox.BrowserToolbox',
    'test_browser_smoke.MapAtScale',
    'test_browser_vms.BrowserVms',
    'test_edge_wizard_browser.Wizard',      # the edge deploy wizard's six steps, to one saved plan
    'test_edge_easypublish.TheForm',  # a subdomain published from the one form: two fields, one review, one code
    'test_edge_exits_browser.ExitsPage',  # the edge controller's Exits view and a resource's several exits: roles, pin, drain, the settings
    'test_edge_domains_browser.DomainsPage',  # the edge controller's Domains page: a domain, the zone editor, drift, a key, the export
    'test_edge_dns_live.HiddenPrimary',  # a real PowerDNS hidden primary and the exit's NSD: TSIG transfer, signed NOTIFY, refusals (docker)
    'test_edge_dns_live.AcmeDnsPdns',  # acme.sh dns_pdns through a scoped key against Pebble and the real primary (docker)
    'test_browser_files_editor.BrowserFilesEditor',
    'test_setup_ui.BrowserSetup',
    'test_setup_ui.BrowserTrustsTheAuthority',   # Chromium trusting the web authority through a fresh NSS database (certutil)
    # a real sshd, Docker, or the kernel's firewall
    'test_feature_routes.RealSshServer',
    'test_agent.RealDocker',         # the agent's real image, built, pushed to a registry started for the test, and run by the real Docker
    'test_edge_site_image.SiteImage',  # the site connector's image enrolling with a controller container (skips without the two images named)
    'test_edge_authelia.AutheliaChecksIt',  # the pinned Authelia image, pulled when missing, validating the configuration init wrote
    'test_edge_exit_image.RulesInNginx',  # the exit's image serving compiled rules to clients at addresses of their own (skips without STORAGEFORGE_TEST_EDGEEXIT_IMAGE)
    'test_edge_worker_image.WorkerBehindNginx',  # a worker in the edge functions' image behind the exit's nginx: the WAF first, fail open and closed (skips without both images)
    'test_edge_doh_image.EncryptedDns',   # the devices' DoH and DoT in the exit's image: a token answers, none or a wrong one and outside the client network do not (skips without STORAGEFORGE_TEST_EDGEEXIT_IMAGE)
    'test_edge_site_dns_image.SiteDns',   # the site's LAN DNS in the connector's image: plain, DoT and DoH from the LAN, an outside source dropped, a token, stale (skips without STORAGEFORGE_TEST_EDGESITE_IMAGE)
    'test_edge_path_image.ProbeInImages',  # the path probe in the site's and the exit's images: bash, wg, nft, a ping with no capability, one round (skips without the images)
    'test_edge_relay_docker.RelayInDocker',  # a site and three exits in the exit's image: kernel WireGuard, the relay's nft, the probe switching, walking and coming back (skips without STORAGEFORGE_TEST_RING_DOCKER=1)
    'test_edge_exit_image.SignInPicks',   # the exit's nginx and Authelia together: whoever the rule nginx picked asks for, however the request is written (skips without STORAGEFORGE_TEST_EDGEEXIT_IMAGE)
    'test_edge_exit_image.AutheliaTakes',  # the pinned Authelia image validating the access_control an exit is given
    'test_edge_login.AutheliaValidates',  # a real authelia binary validating the configuration an exit renders (skips without STORAGEFORGE_TEST_AUTHELIA_BIN)
    'test_edge_exit_image.Pebble',        # acme.sh in the exit's image getting a certificate from a Pebble container over HTTP-01
    'test_edge_exit_smoke.Smoke',         # controller, site connector, target, exit and clients in containers: published, allowed, denied, blocked, logs shipped, signed in
    'test_edge_exit_smoke.SeveralExits',  # two exits, a site and the real PowerDNS: a device across exits, an exit stopped leaving the records (docker)
    'test_agent_files.InDocker',     # the real files plugin under the real kernel's fanotify, in a container with its capabilities
    'test_infra.RealDocker',
    'test_workload_steps.RealDockerStack',   # a compose stack brought up and taken down by the real Docker
    'test_tlssigner_docker.RuntimeStack',    # the same with the full runtime image and docker-compose.yml's own service settings
    'test_tlssigner_docker.SignerAndProxy',  # the proxy and the tls-signer images, built and run: a reissue served without a restart
    'test_image_update.RealDockerUpdate',    # an update and its rollback on a failed healthcheck, by the real Docker
    'test_workload_capture.RealDockerCapture',   # a container started by the real Docker, scanned and captured as compose
    'test_infra.RealIptables',
    'test_infra.RealNft',
    'test_nettransport.RealSshTerminal',
    'test_platform_more.WriterOnRealNftables',
    'test_fwrules_v2.InDocker',          # storageforge-fwrules in a container Docker restarts: boot undoes what was not confirmed
    'test_sfnetdevices.InDocker',        # a stock wg-quick laptop through two access hubs in containers, one killed: WireGuard and nft for real
    'test_sfnetdevices.InDockerHubTopology',   # the same through the two hubs of the hub topology, to both spokes on each path
    'test_chr_servicefrom.ServiceFromOnAChr',   # ros-service-from on a RouterOS CHR in QEMU, and its rollback by the router's own timer
    'test_bmcprobe.SimulatedBmc',    # the BMC probe against DMTF's Redfish mockup server and OpenIPMI's ipmi_sim in containers (SF_BMC_SIM)
    'test_security.RealNftables',
    'test_security.RealSentinel',
    'test_sfnet_rotation.RealWireGuard',
    'test_sfcontroller.RealLink',
    'test_sends.RealSshd',
    # real time: waits, stalls and timers that have to run out
    'test_recovery.StalledWalk',
    'test_rotation.Rotation',
    'test_security.Brake',
    'test_security.Decoys',
    'test_sync_engine.Engine',
    # long walks through the whole product: a scan end to end, every route, every page of a feature
    'test_audit_2026_11_03.SentinelPermission',
    'test_cli_commands.Commands',
    'test_feature_routes.Administration',
    'test_feature_routes.DiscoveryViews',
    'test_feature_routes.MapViews',
    'test_feature_routes.RemovedJobs',
    'test_feature_routes.Reports',
    'test_feature_routes.SecurityPolicies',
    'test_hostlogs.Entrances',
    'test_indexer.EndToEnd',
    'test_platform.VaultTests',
    'test_platform_more.EveryRouteAnswers',
    'test_route_rules.RouteRules',
    'test_scansign.SignedScan',
    'test_wave_fixscan.WholeScan',
    'test_security.Events',
    'test_security.Firewall',
    'test_security.NothingIsInvented',
    'test_security.Wiring',
    'test_whatif_sentences.SentencesInTheAnswer',
}

MEDIUM = {
    'test_changes_mounts.Script',       # bash running the unmount task against a mount table of its own and a umount that never answers
    'test_tlssigner.ProxyEntrypoint',   # the proxy's entrypoint, compiled with cc, in front of a stand-in nginx for a few seconds
    'test_tlssigner.Init',              # the CLI in a subprocess
    'test_files_editor.EditingInNode',   # the editor engine and its input model in node (skips without it)
    'test_files_upload.Scanner',        # a stand-in clamd on a Unix socket of its own, speaking clamd's protocol
    'test_files_upload.UploadRoute',
    'test_files_helper_races.Races',    # the helper as root in a user namespace, raced by the test (skips without user namespaces)
    'test_files_write.HelperWrite',     # the helper's guarded write in bash against a folder of its own
    'test_files_helper.HelperBash',     # SF Files' host helper in bash against a folder of its own
    'test_files_helper.ThroughSsh',     # SshTransport through a stand-in ssh that runs the helper, with a CA key per test
    'test_files_editor.EngineInNode',   # the editor engine's buffer and tokenizer in node (skips without it)
    'test_files_controller.FilesIndex',  # a real local scan per test, read through the controller's files-index routes
    'test_files_controller.WriteBack',   # a real local scan per test, corrected through the controller's write-back route
    'test_hostusers.Script',            # the host accounts sync script, in bash, against stand-in account tools
    'test_wave_pqinventory.Guard',      # reads every source file of the app, the Rust crates and the image scripts
    'test_wave_pqnet.Visible',          # the app and its sign-in, five times over, each with a fresh database
    'test_wave_pqnet.SfnetPsk',         # a vault per test and plans that make, rotate and release preshared keys
    'test_wave_pqnet.LinkPsk',          # the link program, in bash, against a stand-in wg and ip
    'test_wave_sfnetproof.RealLinkProof',   # the link program, in bash, against the same stand-ins, with a vault per test
    'test_wave_sfnetproof.HubLinkProof',    # the same, in the hub topology with the controller a spoke
    'test_wave_sfnetproof.OldLinkPage',     # the app and node running sfnetview.js against its route
    'test_wave_pqnet.DevicePsk',        # the app, a vault and the Toolbox catalog per test
    'test_wave_fixnet.TlsHeadersTrusted',   # the app and its sign-in per test, as test_wave_pqnet.Visible
    'test_wave_tlstruth.FromHere',      # the app and four sign-ins, as test_wave_pqnet.Visible
    'test_wave_tlstruth.SidecarUpstream',   # the tailscale entrypoint against stand-ins, a dozen runs of a second or more
    'test_wave_tlstruth.WebhookTarget',     # openssl handshakes, one of them waiting out a silent listener's share of a 4 s bound
    'test_wave_tlstruth.OneWriterAtATime',  # two writers on the row at once, each wait bounded at 1.5 s so a held lock cannot hang
    'test_wave_tlstruth.NothingComesBack',  # an API connection removed while its check runs, one removal held open for 1 s
    'test_wave_hostinput.MeasureRoute',     # the app and its sign-in per test, posting alias bombs, deep nesting and bad shapes to /api/infra/measure
    'test_wave_hostinput.Numbers',          # the app and its sign-in per test, posting non-finite and oversized numbers through the measure routes
    'test_ssh_timeout.RealSshd',            # an sshd on 127.0.0.1: a command that hangs on the host ends at its timeout, over the master too
    'test_wave_devicesecrets.RealSshd',     # an sshd on 127.0.0.1 per class: the command each exec request carried, with every process's command line watched
    'test_wave_pg.RealPg',           # pg_dump, pg_restore and psql against the STORAGEFORGE_TEST_PG server: a restore takes it seconds
    'test_wave_pg.RealPgSite',       # archive and reset of a site there, each with a restore of the archive's dump
    'test_wave_platform.PbsActions',     # the platform action steps against apifake's real TLS server, a certificate made by openssl per test
    'test_wave_platform.XoActions',
    'test_wave_platform.PanelRedeploy',
    'test_wave_platform.TrueNasActions',  # the same over the real WebSocket client
    'test_wave_platform.WorkloadsCarryActions',
    'test_wave_secscripts.BtrfsRetention',   # bash running the security measurement against stand-in findmnt and btrfs, then the hold
    'test_wave_secplus.DriftReconverge',          # a measurement on the stand-in host, in bash
    'test_wave_secplus.DockerDaemonHardening',    # the docker-daemon step through its Ansible export, against stand-in docker
    'test_wave_pqsign_rs.AgentVerifiesPythonSignatures',   # the agent's verifier built with cargo, run on Python-made vectors
    'test_wave_pqsign_rs.EnclaveMlDsa',                    # the real enclave program making and using ML-DSA-87 keys, with openssl
    'test_wave_fixscan.AgentVerifierAgrees',               # the agent's verifier built with cargo, on a signature the scan wrapper made
    'test_wave_secplus.ReconvergeCoverage',       # each staged plan's script through bash -n
    'test_wave_secplus.SecurityPageUi',           # the Security and Administration pages' scripts in node
    'test_toolbox_steps.Steps',      # bash running the Toolbox steps against stand-in podman, systemctl, apt and curl
    'test_toolbox_catalog_a.Socket',  # bash running a panel install against the same stand-ins
    'test_toolbox_catalog_a.Probes',  # the adapter probes of the 0.5.13 entries as bash, against stand-ins that print what the real tools print
    'test_toolbox_b.Sections',        # bash running the 0.5.13 adapter reading sections against stand-ins
    'test_toolbox_b.PanelSteps',      # bash running the 0.5.13 panel steps (caddy-route, ips-decision, trivy-scan)
    'test_toolbox_entries_c.EngineFilesRun',  # bash running container file injection and restarts
    'test_toolbox_restore.RestoreTest',       # bash running restic and Borg restore tests against stand-ins
    'test_toolbox_restore.RealRestic',        # the same against real restic when installed
    'test_netconsole.Receiver',       # the netconsole receiver on a real UDP socket, waiting for its batches to be stored
    'test_netconsole.TheStep',        # bash running the netconsole step against stand-ins for ip and modprobe
    'test_netconsole.Pstore',         # bash running the scan's pstore script on real files
    'test_agent.Setup',              # bash running the agent's setup script against a stand-in host
    'test_agent.Requests',           # the real storageforge-agentctl, built with cargo, asked directly
    'test_agent.Lifecycle',          # the same, with the real agent started where a runtime would start it
    'test_agent.NoRuntime',
    'test_agent.LxcOnly',
    'test_agent_tunnel.EgressRule',  # nft loading the agent's egress rule in a network namespace of its own
    'test_agent_tunnel.RealAgent',   # the real agent over TCP to a receiver in Python
    'test_accessrules.NftCheck',     # nft reading the StorageForge network tables in check mode, and loading one, in a network namespace of its own
    'test_accessrules.StepOnAHost',  # bash running the sfnet-rules step and storageforge-fwrules against a stand-in nft
    'test_accessrules.Page',            # node running sfnetrulesview.js against the real routes, as test_wave_sfnetproof.OldLinkPage
    'test_agent_receiver.Identity',  # the receiver on a port of its own, with agents played over real Noise sessions
    'test_agent_receiver.Counted',
    'test_agent_receiver.Quotas',
    'test_agent_receiver.Rate',
    'test_agent_receiver.Sessions',
    'test_agent_receiver.OneAtATime',
    'test_agent_receiver.DeliveryFrames',
    'test_agent_receiver.Delivery',  # the whole road: sfagent, the real agentctl and agent, and the real receiver
    'test_agent_guard.Outside',      # wipe and stop: the real agentctl's check from outside and its wipe, against a stand-in host
    'test_agent_guard.Reports',
    'test_agent_guard.LastWord',     # the real agent's last word through the real tunnel and receiver
    'test_agent_plugins.ReceiverResume',
    'test_agent_plugins.OverQuota',
    'test_agent_plugins.LogsRoad',   # the real logs and heartbeat plugins through the real tunnel, reading journal files systemd wrote
    'test_agent_scan.Scan',          # the real scan plugin's carried script against a stand-in host
    'test_agent_sentinel.Road',      # the real sentinel plugin reading journal files systemd wrote
    'test_agent_monitoring.Adopt',   # a host set up by hand and adopted through the real storageforge-agentctl
    'test_agent_console.Grant',      # the real storageforge-agentctl writing and taking out a console's key line
    'test_sshca.Certificates',       # a real sshd, started for one test
    'test_sshcerts.TrustStep',       # the trust and revocation steps against a real sshd, reloaded
    'test_sshcerts.CaInTheEnclave',  # the real enclave program signing a certificate
    'test_tunnel_exposure.Steps',    # bash running the two tunnel steps against stand-ins
    'test_pool_steps.Bash',          # bash running the pool and LUKS steps against stand-ins, and the real cryptsetup on an image
    'test_pool_steps.Checks',        # shellcheck over a plan of every pool step
    'test_network_steps.Bash',       # bash running the network steps against stand-ins for ip, netplan, nmcli, networkctl and ifup
    'test_network_steps.Checks',     # shellcheck over a plan of every network step
    'test_wave_net.NatAndListsOnNftables',   # NAT rules, address lists and drops in the real nft of a network namespace, across runs and a reboot
    'test_wave_net.NatAndListsOnIptables',   # the same in the real iptables, with a stand-in ipset
    'test_wave_net.Steps',           # shellcheck over a plan of NAT, list and drop steps, and their playbook
    'test_fwrules_v2.Units',         # storageforge-fwrules' rollback units and the reboot that undoes them, in the real nft of a network namespace
    'test_fwrules_v2.ForwardDrop',   # frames injected across sf0 and sfe-* in a network namespace, counted by the sfnet forward chain
    'test_ringpath.AgentInBash',     # the path probe in bash: its vectors, rounds against stand-in ping and wg, and the step against a stand-in systemctl
    'test_sfnet_relays.Steer',       # the path probe in bash reading a steer file and a drill's force file, against stand-in ping and wg
    'test_sfnet_relays.LinkV3',      # the controller's link starting and stopping the path probe, in bash against stand-ins
    'test_sfnet_relays.RelayOnAHost',    # the sfnet-relay step with storageforge-fwrules and the real nft of a network namespace
    'test_learnfwd.WireGuardThroughIt',  # two kernel WireGuard ends behind nft NATs in network namespaces, meeting at the learning relay
    'test_sfnet_learn.AgentLearns',      # the path probe in bash steering a learning pair, against stand-in ping and wg
    'test_sfnet_learn.LearnOnAHost',     # the sfnet-relay step installing the learning relay, with storageforge-fwrules and the real nft of a namespace
    'test_lockdown.StepOnAHost',     # the mgmt-lockdown step with storageforge-fwrules and the real nft of a network namespace, SYNs injected
    'test_lockdown.AdminRuleOnAHost',   # the plan's sfnet-rules table with the admin rule, loaded in a network namespace, then the step
    'test_lockdown_enforce.EnforceOnAHost',   # enforce in a network namespace: real connections from LAN, sf0 and a DNATed container; the lifeline
    'test_lockdown_ui.TheLink',      # the controller's link with the real wg, ip and nft of a network namespace: the UI table, its deadline, its confirm
    'test_sfnet_relays.Pull',        # the directory pull script on both ends of a relayed pair: real ssh-keygen and openssl, a stand-in wg
    'test_sfnet_ring_docker.RingInDocker',   # relays for real in Docker: WireGuard, socat, nft, tcpdump (STORAGEFORGE_TEST_RING_DOCKER=1)
    'test_lockdown_docker.LockdownInDocker',   # enforce for real in Docker: sf0 over WireGuard, sshd, the confirm, a restart, the lifeline (STORAGEFORGE_TEST_LOCKDOWN_DOCKER=1)
    'test_lockdown_docker.UiLockInDocker',     # the controller's link locks its UI port to an operator device, and drops it at the deadline
    'test_sfnetdevices.NftCheck',    # nft reading every member's table with an access hub's forward rules, in a network namespace of its own
    'test_sfnetdevices.GuardOnAHost',    # an access hub's sfnet-rules step and its way back, in the real nft and sysctl of a network namespace
    'test_mgmtgw.NftCheck',    # nft reading a management gateway's table, and exposure walking it, in a network namespace of its own
    'test_mgmtgw.GuardOnAGateway',    # a management gateway's sfnet-rules step and its way back, in the real nft of a network namespace
    'test_mgmtgw_lab.ThroughAGateway',    # the controller's link, two gateways, a hub and a device on a LAN in namespaces: WireGuard, forwarding, nft, routes
    'test_bmcprobe.Probe',    # the BMC probe against a fake BMC on loopback: IPMI over UDP, plain HTTP, TLS made by the real openssl, Redfish
    'test_connections.MoreCollected',    # the collector's lines in bash against stand-ins, and a CA made by the real openssl
    'test_overlay_steps.NetBird',    # bash running the join and leave steps against stand-ins, on a PATH of their own
    'test_overlay_steps.ZeroTier',
    'test_overlay_steps.OpenZiti',
    'test_overlay_steps.Headscale',  # the vault command over a stand-in ssh, and the tailscale step joining through Headscale
    'test_overlay_steps.NebulaReal',     # the real nebula-cert and nebula, where they are found
    'test_overlay_steps.NebulaJoin',     # the vault's CA, the real nebula-cert, and the step
    'test_overlay_steps.NebulaNetwork',  # two real Nebula nodes in network namespaces of this account
    'test_scan_progress.Watched',    # a real local scan, watched
    'test_scan_progress.JobsList',
    'test_enclave.Enclave',          # the real enclave program, built with cargo, and the real ssh-add and ssh-keygen
    'test_enclave.VaultThroughEnclave',   # the vault, the agent helper, deploy's signer and the audit log with the enclave configured
    'test_enclave.Supervised',       # the VM started and watched, killed once, and started again
    'test_enclave.SupervisedByFirecracker',
    'test_enclave.EnclaveImage',     # the same again in the micro VM, where the image has been built and KVM is here
    'test_enclave_unlock.Unlock',    # the starter, a server that forgets the secret, and a person typing it: the real enclave program
    'test_enclave_stepup.StepUp',    # step-up checked inside: passwords, FIDO2 assertions made in software, tokens, lock-downs
    'test_enclave_stepup.ShortTokens',
    'test_enclave_release.Release',  # releases bound to a step, host or platform, written into the audit log from inside, and the chain's head
    'test_enclave_counts.Counts',     # limits per kind of task, and notifications from the enclave's own counts
    'test_enclave_lock2.SecondLock',  # the second lock on the KEK, with the enclave and without
    'test_enclave_channel.Channel',   # the Noise channel and the pinned key, with a relay that reads and changes what crosses
    'test_wave_pqnoise.EnclaveLive',  # the real enclave program and the post-quantum channel: built with cargo the first time
    'test_wave_pqnoise.ReceiverRecords',  # the receiver on a port of its own, an old agent's classical handshake refused and recorded
    'test_wave_fixnoise.ReceiverBatches',  # the receiver on a port of its own: batches refused until the agent's ML-DSA-87 key is pinned
    'test_wave_fixnoise.RealPinning',     # the real storageforge-agentctl and agent: the ML-DSA-87 key pinned at enrollment and apply
    'test_wave_agentsetup.UpgradeFrom0611',  # the real storageforge-agentctl and agent on a host in the state v0.6.11 left: Set up again
    'test_wave_agentsetup.RealV0611',        # the real programs of v0.6.11 (where STORAGEFORGE_TEST_V0611_AGENT names them), then this tree's
    'test_rotate_keys.Rewrap',        # the vault key rewrapped on schedule inside the enclave
    # bash, telnet and console sessions run for real
    'test_console.Api',
    'test_desktop_steps.Dux',
    'test_desktop_steps.WrittenProfile',
    'test_osinstall.TheScript',
    'test_cloudinit_goldens.VmCreateSeed',      # the writers' own Bash, run with stand-ins, against the golden seed files
    'test_cloudinit_goldens.OsInstallSeed',
    'test_cloudinit_goldens.PveVmLogin',
    'test_cloudinit_vmcreate.Seed',            # t_vm_create with a template, run with the goldens' stand-ins: the seed, its mode, the report
    'test_cloudinit_incus.Bash',               # t_incus with a template against a stand-in incus: the config on stdin, the variant, the profiles
    'test_cloudinit_pve.Bash',                 # t_pve_vm with a template against stand-in qm and pvesm: the snippets, their mode, cicustom, the undo
    'test_cloudinit_osinstall.Seed',           # t_os_install's first-boot part with a template, run as the goldens run it: the folder, the mounts, the secrets
    'test_cloudinit.SlotsInBash',              # the slot filler every script that delivers rendered cloud-init carries, run in bash
    'test_cloudinit_secrets.SlotsInBash',      # its pwhash and b64 slots, from the vault secrets on the host, and openssl's fallback
    'test_cloudinit_secrets.Seed',             # t_vm_create with a template that names secrets, delivered as an apply delivers them
    'test_cloudinit_secrets.NowhereElse',      # a known secret searched for in every plan, script, export, preview, run output and row
    'test_truenas_seed.Bash',                  # the TrueNAS seed script against stand-in midclt, zfs and image writers: what it writes and attaches
    'test_osinstall_more.AnAddressSetByHand',   # the real ip in a network namespace of this user's own
    'test_osinstall_more.SecureBoot',
    'test_osinstall_more.StartedByBios',
    'test_osoffer.OnlyInThatSystem',
    'test_selfupdate.Installer',
    'test_selfupdate.EdgeRoles',               # the same script as SF Edge's controller, an exit and a site: their compose files, the controller's release as a ceiling, the quiet window
    'test_release_channels.Workflow',          # release.yml's own shell in bash, against a clone whose origin has the four branches
    'test_release_channels.Installer',         # install.sh --auto-update against a local repository, with stand-in docker and systemctl
    'test_install_lxc.NftCheck',               # install.sh's private-bridge table through nft -c, and its boot loader, in a namespace of the test's own
    'test_install_exit.NftCheck',              # install.sh --exit's forwards (table ip storageforge_edge_dnat) and the bridge's table through nft -c, and the boot loader, in a namespace
    'test_sfnetwork.InterfaceStep',
    'test_sfnet_paths.RealSsh',     # a real sshd on a loopback address, and real ssh to it
    'test_hostpaths.RealSsh',       # a real sshd on a second loopback address: the walk to it, and a host key there that is not the host's
    'test_selfupdate.Repository',
    'test_console.Session',
    'test_console_open.Open',
    'test_errlog.ExitWhileWriting',
    'test_nettransport.Telnet',
    'test_pkglist.Collect',
    'test_platform.OpsTests',
    'test_platform_more.WriterOnRealIptables',
    'test_scheduler.HostSideSafetyTests',
    'test_scheduler.RawCommandTests',
    'test_scheduler.RunnerTests',
    'test_sends.Generated',
    'test_props_scripts.HostileValuesAnywhere',
    'test_backuptools.Bash',                   # the bk_* functions of storageforge-job in bash, against stand-in restic, borg and kopia
    'test_props_backuptools.HostileInBash',    # hostile values through the conf and bk backup, in bash
    'test_backup_jobs.Program',                # storageforge-job run, verify, dryrun, init, forget and test of a backup job, against stand-in tools
    'test_backup_jobs.KeyIn',                  # the deploy script's copy of a repository key into its root-only file, in bash
    'test_backup_jobs.CredsIn',                # the deploy script's copy of a backend's credentials into the job's root-only files, in bash
    'test_backup_jobs.Reload',                 # a rotated storage credential into the backup jobs that hold it, the rotation's scripts in bash
    'test_backup_jobs.RemovedInBash',          # what each tool's retention printed, read in bash as parse_retention reads it
    'test_backup_hostkind.RepoServe',          # the repository host's forced command: one server per job, its conf read line by line, in bash
    'test_backup_hostkind.HostProgram',        # a job into another host's repository, its routes, append-only and the retention job, in bash
    'test_backadopt.Scripts',                  # an imported backup's pause, retention and restore scripts in bash, against stand-in tools
    'test_backtakeover.Bash',                  # taking a backup over and giving it back, in bash, against a cron file and stand-in systemctl
    'test_backtakeover.Program',               # storageforge-job with the host's own password file, against a stand-in restic
    'test_backup_runmode.RunProgram',          # storageforge-job with the key and credentials on its stdin, against stand-in tools
    'test_backup_restore.Program',             # storageforge-job snapshots, ls and restore in bash, against stand-in restic, borg and kopia
    'test_backup_restore.RunProgram',          # the same with the key on its stdin
    'test_backup_tieins.RestoreLatest',        # storageforge-job restore-latest of a restore test, in bash, against stand-in tools
    'test_backfind.Search',                    # the BACKFIND search script in sh, against cron files, units and configs
    'test_folderwork.Worker',
    'test_storage_ops.Types',
    'test_updates.Script',
    'test_preupdate.Tool',              # bash running sf-preupdate against stand-in zfs, zpool and findmnt
    'test_preupdate.ToolLvm',           # the same against stand-in lvs, vgs and lvcreate
    'test_preupdate.ToolBtrfs',         # the same against stand-in btrfs and snapper
    'test_preupdate.ToolRsync',         # a real file-level copy of a throwaway tree, and its restore
    'test_preupdate.RestoreRuns',       # the restore steps run against stand-ins, btrfs on a throwaway tree
    'test_preupdate.OtherHooks',        # hand-made hooks found, disabled and put back on a throwaway /etc
    # longer API walks
    'test_audit_2026_11_03.EveryWayToAHold',
    'test_consistency.EgressFirewall',
    'test_cloudinit_store.Api',
    'test_design_versions.Api',
    'test_infra.Network',
    'test_infra.ThroughTheRoutes',
    'test_kvm.Api',
    'test_platform.ServerTests',
    'test_remote_nodes.Lockdown',
    'test_roles.SearchOnly',
    'test_scan_signs.Signs',
    'test_scheduler.SchedulerSafetyTests',
    'test_scheduler.Step5Tests',
    # reads every file in the repository
    'test_source_hygiene.SourceHygiene',
    # node running the Clone form, and bash checking a script of each of the four confirmed steps
    'test_wave_plans.CloneForm',
    'test_wave_plans.DestructiveConfirmOnSave',
    # node running a page's own script against a small DOM, its requests answered by the real routes (test_wave_keys)
    'test_wave_keys.SshCaPage',
    'test_wave_keys.GivenSecretWeb',
    'test_wave_keys.SecretPolicy',
    'test_wave_keys.SendSecret',
    'test_wave_keys.SecretFileRotation',     # and bash running the secret-file step and the rotation script
    'test_wave_keys.SfnetDirectoryOnAHost',  # bash running the sfnet-directory step and the roaming peer's pull script, with ssh-keygen
    'test_wave_keys.SfnetDirectoryPage',
    # post-quantum SSH key exchange (test_wave_pqssh): every controller builder against a stand-in ssh, bash and shellcheck over the
    # host-run functions and scripts, the probe's timeouts, a real unprivileged sshd for the probe, a refusal and the ssh-pq-kex step
    'test_wave_pqssh.ControllerSites',
    'test_wave_pqssh.HostScripts',
    'test_wave_pqssh.Probe',
    'test_wave_pqssh.Refusals',
    'test_wave_pqssh.RealSshd',
    'test_wave_pqssh.SshdStep',
    'test_wave_pqssh.Page',
    'test_wave_fixsshpolicy.AddressException',   # a whole scan of this machine, as if over SSH, moves an address's exception to its host
    'test_wave_fixsshpolicy.Routes',             # the web app per test, Check all in a background thread, a probe that runs into its timeout
    'test_wave_sshsmall.WhoSeesWhat',            # the web app per test, custom roles reading the crypto inventory and one machine's state
    'test_wave_pqsign.DeployFlow',          # the real runner behind a stand-in ssh, with ssh-keygen and openssl, per deploy
    'test_wave_pqsign.AgentSignatures',     # the agent setup in bash on a stand-in host, and ML-DSA signing per request
    'test_wave_pqsign.SfnetDirectory',      # bash running the sfnet-directory step and the pull script, with ssh-keygen and openssl
    'test_wave_fixsig.OneGrammar',          # every signature vector through Python, the agent (cargo), the hosts' bash and the pull script
    'test_wave_sigsmall.SignersLineGrammar',    # the signers-file vectors through Python, the CLI and the agent (cargo), and sign.sh --verify
    'test_wave_sigsmall.EvidenceRecipe',        # a real vault per test, and the evidence recipe run as written with jq, ssh-keygen and python
    'test_wave_sigsmall.CiSigningVirtualenv',   # CI's install step run for real: a virtualenv and pip per test, beside a runner's own
    'test_wave_fixsig.SfnetSticky',         # bash running the sfnet-directory step and the pull script, with ssh-keygen and openssl
    'test_wave_fixsig.PreferredRunners',    # the real runner behind a stand-in ssh, with a stand-in openssl and the real one, per deploy
    'test_wave_fixsshsites.RcloneSftp',     # the share's client in bash with the real rclone, against a real rclone serve sftp
    'test_wave_hostrun.Routes',             # the web app per test
    'test_wave_hostrun.MoveUnits',          # the move script's unit functions in bash, and shellcheck on them and the whole script
    'test_wave_hostrun.Races',              # an install from a second connection, given half a second to come in between a read and its write
    'test_edge_tls.RealTls',                # the edge controller served over real TLS on loopback, nodes joining it, and openssl's handshake
    'test_edge_install.Options',            # install.sh run with its options, and shellcheck on it
    'test_edge_install.InstallEdge',        # install.sh's --edge part in sh, against a stand-in docker
    'test_edge_net.RealWireGuard',          # the node's ip and wg commands, run by the kernel's WireGuard in a namespace of the test's own
    'test_edge_sites.RealNft',              # the site connector's firewall through the kernel's nft, in a namespace of the test's own
    'test_edge_sites.Step',                 # the edge-site step's bash, against a stand-in docker
    'test_edge_exit.NftCheck',              # the exit's firewall tables through nft, checked and loaded in a namespace of the test's own
    'test_edge_exit.BansAfterARestart',     # CrowdSec's bans through the kernel's nft over restarts, in a namespace of the test's own
    'test_edge_exit_perms.NoDacRootReal',   # the exit's nameserver folders and error pages made by a root with the exit's capabilities only, in a user namespace
    'test_edge_devices.Firewall',           # the client network's firewall through nft, and a device's packets dropped, in namespaces of the test's own
    'test_edge_sitedns.Firewall',           # the site's LAN DNS rules through nft -c, in a namespace of the test's own
    'test_edge_sitedns.Step',               # the edge-site step's compose file in bash, the same as Python's
    'test_edge_sitedns.Compose',            # compose.yml and compose.dns.yml through docker compose config, when it is here
    'test_edge_exit_steps.ExitStep',        # the edge-exit, edge-route and edge-cert steps' bash, against a stand-in docker
    'test_edge_exit_steps.DnatOnAHost',     # the edge-dnat step and storageforge-fwrules through the kernel's nft, in a namespace of the test's own
    'test_edge_deploy.ControllerScript',    # the edge-controller step's bash, against a stand-in docker
    'test_edge_setup.FirstAdminScript',     # the edge-controller step's first admin, against the same stand-in docker
    'test_edge_connection.Pinning',         # the pinned client against a real TLS server on loopback
}

BLOCKS = ('light', 'medium', 'heavy')


def block_of(test_id: str) -> str:
    """'test_x.Class.test_y' → its block."""
    name = '.'.join(test_id.split('.')[:2])
    return 'heavy' if name in HEAVY else 'medium' if name in MEDIUM else 'light'


def is_random(test_id: str) -> bool:
    return test_id.startswith('test_props_')
