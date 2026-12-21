"""The edge controller's own SQLite database, and its schema.

Not the main controller's database, migrations or dbfactory: the edge controller has to run with the main controller gone (owner's
answer 9). Each migration is a step in MIGRATIONS, applied once, in order, and counted in PRAGMA user_version.

edge_resources, edge_targets and edge_sites are made now, empty, as the spec's Data section has them, so later phases fill them
without moving anything (phases 2 and 3 add the network's settings, sites and targets). edge_tokens, edge_bundles and edge_nonces are phase 1's: an enrolment token is kept only as its
SHA-256, a bundle as the signed manifest a node fetches, a nonce for as long as a request carrying it could still be taken.
"""
from __future__ import annotations

import sqlite3

MIGRATIONS: list[str] = [
    # 1: the first slice: nodes, tokens, bundles, settings, the audit log, and the empty tables of later phases
    """
    CREATE TABLE edge_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    CREATE TABLE edge_nodes (
        name TEXT PRIMARY KEY,
        kind TEXT NOT NULL CHECK (kind IN ('exit', 'site')),
        host TEXT,
        wg_public TEXT NOT NULL,
        sign_public TEXT NOT NULL,              -- the node's hybrid public key, as JSON
        enrolled_at INTEGER NOT NULL,
        last_pull INTEGER,
        bundle_serial INTEGER NOT NULL DEFAULT 0,   -- the newest bundle made for it
        applied_serial INTEGER NOT NULL DEFAULT 0,  -- the newest it said it applied
        state TEXT NOT NULL DEFAULT 'enrolled',
        last_report TEXT                         -- its last report, as JSON
    );
    CREATE TABLE edge_tokens (
        token_hash TEXT PRIMARY KEY,             -- SHA-256 of the secret, in hex; the secret itself is never kept
        name TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('exit', 'site')),
        replace_node INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at INTEGER
    );
    CREATE TABLE edge_bundles (
        node TEXT NOT NULL,
        serial INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        manifest TEXT NOT NULL,                  -- the canonical JSON that was signed
        signature TEXT NOT NULL,                 -- both halves, as JSON
        PRIMARY KEY (node, serial)
    );
    CREATE TABLE edge_nonces (
        node TEXT NOT NULL,
        nonce TEXT NOT NULL,
        seen_at INTEGER NOT NULL,
        PRIMARY KEY (node, nonce)
    );
    CREATE TABLE edge_audit (
        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts_us INTEGER NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        subject TEXT,
        outcome TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
    );
    CREATE TRIGGER edge_audit_no_update BEFORE UPDATE ON edge_audit
    BEGIN SELECT RAISE(ABORT, 'edge_audit is append-only'); END;
    CREATE TRIGGER edge_audit_no_delete BEFORE DELETE ON edge_audit
    BEGIN SELECT RAISE(ABORT, 'edge_audit is append-only'); END;
    CREATE TABLE edge_resources (
        name TEXT PRIMARY KEY,
        domain TEXT UNIQUE NOT NULL,
        exit_host TEXT,
        standby_host TEXT,
        protocol TEXT NOT NULL,
        balance TEXT,
        waf_mode TEXT NOT NULL DEFAULT 'block',
        detect_until INTEGER,
        paranoia INTEGER NOT NULL DEFAULT 1,
        login TEXT NOT NULL DEFAULT 'none',
        rate_limit TEXT,
        exclusions_json TEXT NOT NULL DEFAULT '[]',
        state TEXT NOT NULL DEFAULT 'new',
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        updated_at INTEGER,
        updated_by TEXT
    );
    CREATE TABLE edge_targets (
        resource TEXT NOT NULL,
        site TEXT NOT NULL,
        address TEXT NOT NULL,
        port INTEGER NOT NULL,
        weight INTEGER NOT NULL DEFAULT 1,
        backup INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (resource, site, address, port)
    );
    CREATE TABLE edge_sites (
        name TEXT PRIMARY KEY,
        host TEXT UNIQUE,
        state TEXT NOT NULL DEFAULT 'new',
        image TEXT,
        allowed_targets_json TEXT NOT NULL DEFAULT '[]',
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        updated_at INTEGER,
        updated_by TEXT
    );
    """,
    # 2: phase 1b: plans, the changes a person reviews and confirms again before they are applied. People are Authelia's, not ours.
    """
    CREATE TABLE edge_plans (
        plan_id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        params_json TEXT NOT NULL,               -- what was asked for: names, roles, modes; never a secret or a token
        changes_json TEXT NOT NULL,              -- [{object, before, after}]: the diff a person reviews
        summary TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'planned' CHECK (state IN ('planned', 'applied', 'discarded', 'stale', 'failed')),
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        decided_at INTEGER,
        decided_by TEXT,
        result_json TEXT
    );
    """,
    # 3: phases 2 and 3: the edge network and sites. A node's public seal key (seal.py), which its preshared keys are sealed to;
    # the port a site listens on for each target, on its edge network address; when a site was retired.
    """
    ALTER TABLE edge_nodes ADD COLUMN seal_public TEXT;
    ALTER TABLE edge_targets ADD COLUMN listen_port INTEGER;
    ALTER TABLE edge_sites ADD COLUMN retired_at INTEGER;
    CREATE UNIQUE INDEX edge_targets_listen ON edge_targets (site, listen_port);
    """,
    # 4: phase 4, the exit: each resource's access rules in order (accessrules.py's model, validated before it is stored) and the
    # named rule lists they share; the public port of a TCP or UDP resource. The edge controller's own tables, not main's
    # access_rules and access_lists: it runs without the main controller (owner's answer 9).
    """
    CREATE TABLE edge_lists (
        name TEXT PRIMARY KEY,
        entries_json TEXT NOT NULL DEFAULT '[]',
        comment TEXT NOT NULL DEFAULT '',
        updated_at INTEGER,
        updated_by TEXT
    );
    CREATE TABLE edge_rules (
        resource TEXT NOT NULL,
        position INTEGER NOT NULL,
        rule_json TEXT NOT NULL,                 -- {action, match, [groups], [close], [comment]}: no row matching is deny
        PRIMARY KEY (resource, position)
    );
    ALTER TABLE edge_resources ADD COLUMN public_port INTEGER;
    """,
    # 5: phase 5, monitoring: what the nodes ship (logship.py) counted, never the lines themselves (edgevisitors.py), and the
    # alerts (monitor.py). Every table with an address in it is pruned at the retention, 14 days (owner's answer 17).
    """
    ALTER TABLE edge_nodes ADD COLUMN ship_seq INTEGER NOT NULL DEFAULT 0;   -- the newest batch taken from it
    ALTER TABLE edge_nodes ADD COLUMN last_ship INTEGER;
    ALTER TABLE edge_nodes ADD COLUMN status_json TEXT;                      -- its last status: counters, drops, bans, certs, handshakes
    CREATE TABLE edge_visitors (
        resource TEXT NOT NULL,
        address TEXT NOT NULL,
        country TEXT,
        asn INTEGER,
        asn_name TEXT,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        requests INTEGER NOT NULL DEFAULT 0,
        errors INTEGER NOT NULL DEFAULT 0,       -- answers of 400 and up that no rule refused
        denied INTEGER NOT NULL DEFAULT 0,       -- refused by an access rule (403 or no answer)
        waf_matches INTEGER NOT NULL DEFAULT 0,
        blocked INTEGER NOT NULL DEFAULT 0,      -- blocked by the WAF
        bytes_in INTEGER NOT NULL DEFAULT 0,
        bytes_out INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (resource, address)
    );
    CREATE INDEX edge_visitors_seen ON edge_visitors (last_seen);
    CREATE INDEX edge_visitors_country ON edge_visitors (country);
    CREATE TABLE edge_traffic (
        resource TEXT NOT NULL,
        hour INTEGER NOT NULL,                   -- unix seconds at the start of the hour, UTC
        requests INTEGER NOT NULL DEFAULT 0,
        errors_4xx INTEGER NOT NULL DEFAULT 0,
        errors_5xx INTEGER NOT NULL DEFAULT 0,
        denied INTEGER NOT NULL DEFAULT 0,
        waf_matches INTEGER NOT NULL DEFAULT 0,
        waf_blocks INTEGER NOT NULL DEFAULT 0,
        bytes_in INTEGER NOT NULL DEFAULT 0,
        bytes_out INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (resource, hour)
    );
    CREATE TABLE edge_paths (
        resource TEXT NOT NULL,
        day INTEGER NOT NULL,                    -- unix seconds at the start of the day, UTC
        path TEXT NOT NULL,                      -- never a query string
        requests INTEGER NOT NULL DEFAULT 0,
        errors INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (resource, day, path)
    );
    CREATE TABLE edge_waf (
        waf_id INTEGER PRIMARY KEY AUTOINCREMENT,
        at INTEGER NOT NULL,
        node TEXT NOT NULL,
        resource TEXT,
        client TEXT NOT NULL,
        country TEXT,
        asn INTEGER,
        method TEXT,
        path TEXT,                               -- never a query string, never what a rule matched
        status INTEGER,
        blocked INTEGER NOT NULL,
        rule_id TEXT NOT NULL,
        message TEXT
    );
    CREATE INDEX edge_waf_at ON edge_waf (at);
    CREATE TABLE edge_rule_hits (
        resource TEXT NOT NULL,
        rule_key TEXT NOT NULL,                  -- accessrules.rule_key: the rule's own name, kept when others move around it
        first_seen INTEGER NOT NULL,             -- since when the controller has known the rule
        last_hit INTEGER,
        hits INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (resource, rule_key)
    );
    CREATE TABLE edge_alerts (
        key TEXT PRIMARY KEY,                    -- kind:subject
        kind TEXT NOT NULL,
        subject TEXT NOT NULL,
        level TEXT NOT NULL,
        text TEXT NOT NULL,
        first_at INTEGER NOT NULL,
        last_at INTEGER NOT NULL,
        notified_at INTEGER,
        cleared_at INTEGER
    );
    """,
    # 6: phase 6, the sign-in: whether a resource's targets are told who signed in (Remote-User and the rest), off unless asked
    """
    ALTER TABLE edge_resources ADD COLUMN forward_identity INTEGER NOT NULL DEFAULT 0;
    """,
    # 7: phase 6a, remote devices (edgedevices.py): a phone or laptop on an exit's client network, identified by its WireGuard key
    # and belonging to a person (an Authelia username). Never a private key: a key made here is shown once and forgotten, and the
    # preshared key is kept only sealed to the device's exit. Who reached what, per device, counted as visitors are (14 days).
    # A resource's audience: public (the internet, as before), private (remote devices only, at <name>.edge.internal), or both.
    """
    CREATE TABLE edge_devices (
        name TEXT PRIMARY KEY,
        owner TEXT NOT NULL,                     -- the Authelia username of the person it is for
        exit TEXT NOT NULL,                      -- the exit it connects to: its home exit
        address TEXT NOT NULL,                   -- its one address on that exit's client network
        wg_public TEXT NOT NULL UNIQUE,
        key_made_here INTEGER NOT NULL DEFAULT 0,    -- 1: "make it for me", a recorded exception (the key was shown once)
        groups_json TEXT NOT NULL DEFAULT '[]',
        state TEXT NOT NULL DEFAULT 'active',
        psk_json TEXT NOT NULL,                  -- the preshared key, sealed to the exit (seal.py); never in the clear
        psk_seal TEXT NOT NULL,                  -- the fingerprint of the exit's seal key it was sealed to
        last_handshake INTEGER,
        rx_bytes INTEGER,
        tx_bytes INTEGER,
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        UNIQUE (exit, address)
    );
    CREATE TABLE edge_device_hits (
        device TEXT NOT NULL,
        resource TEXT NOT NULL,
        day INTEGER NOT NULL,                    -- unix seconds at the start of the day, UTC
        requests INTEGER NOT NULL DEFAULT 0,
        denied INTEGER NOT NULL DEFAULT 0,
        bytes_in INTEGER NOT NULL DEFAULT 0,
        bytes_out INTEGER NOT NULL DEFAULT 0,
        last_at INTEGER NOT NULL,
        PRIMARY KEY (device, resource, day)
    );
    ALTER TABLE edge_resources ADD COLUMN audience TEXT NOT NULL DEFAULT 'public';
    """,
    # 8: phase 7, a main controller that manages this one (admin.py): trusted by its hybrid public key, pinned when a deploy hands it
    # over or when it redeems a one-time admin token (kept only as its SHA-256, as an enrolment token is). Its nonces go in
    # edge_nonces as admin:<name>.
    """
    CREATE TABLE edge_admins (
        name TEXT PRIMARY KEY,
        sign_public TEXT NOT NULL,               -- its hybrid public key, as JSON
        fingerprint TEXT NOT NULL,
        how TEXT NOT NULL DEFAULT 'deployed' CHECK (how IN ('deployed', 'adopted')),
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        last_seen INTEGER
    );
    CREATE TABLE edge_admin_tokens (
        token_hash TEXT PRIMARY KEY,             -- SHA-256 of the secret; the secret itself is never kept
        name TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at INTEGER
    );
    """,
    # 9: the controller on the edge network. The last time a node pulled at the controller's own address instead of over the edge
    # network (the node-public-url alert), and over the edge network (after which its URL is closed to it). The tokens' bootstrap
    # members live in the network's own setting.
    # The controller's own link is a node of kind controller: both tables are made again with that kind allowed (SQLite cannot
    # change a CHECK in place), every row and column kept.
    """
    CREATE TABLE edge_nodes_new (
        name TEXT PRIMARY KEY,
        kind TEXT NOT NULL CHECK (kind IN ('exit', 'site', 'controller')),
        host TEXT,
        wg_public TEXT NOT NULL,
        sign_public TEXT NOT NULL,              -- the node's hybrid public key, as JSON
        enrolled_at INTEGER NOT NULL,
        last_pull INTEGER,
        bundle_serial INTEGER NOT NULL DEFAULT 0,   -- the newest bundle made for it
        applied_serial INTEGER NOT NULL DEFAULT 0,  -- the newest it said it applied
        state TEXT NOT NULL DEFAULT 'enrolled',
        last_report TEXT,                        -- its last report, as JSON
        seal_public TEXT,
        ship_seq INTEGER NOT NULL DEFAULT 0,
        last_ship INTEGER,
        status_json TEXT,
        url_pull_at INTEGER,                     -- its last pull at the controller's own address
        tunnel_pull_at INTEGER                   -- its last pull over the edge network
    );
    INSERT INTO edge_nodes_new (name, kind, host, wg_public, sign_public, enrolled_at, last_pull, bundle_serial, applied_serial, state,
                                last_report, seal_public, ship_seq, last_ship, status_json)
        SELECT name, kind, host, wg_public, sign_public, enrolled_at, last_pull, bundle_serial, applied_serial, state, last_report,
               seal_public, ship_seq, last_ship, status_json FROM edge_nodes;
    DROP TABLE edge_nodes;
    ALTER TABLE edge_nodes_new RENAME TO edge_nodes;
    CREATE TABLE edge_tokens_new (
        token_hash TEXT PRIMARY KEY,             -- SHA-256 of the secret, in hex; the secret itself is never kept
        name TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('exit', 'site', 'controller')),
        replace_node INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at INTEGER
    );
    INSERT INTO edge_tokens_new SELECT token_hash, name, kind, replace_node, created_at, created_by, expires_at, used_at FROM edge_tokens;
    DROP TABLE edge_tokens;
    ALTER TABLE edge_tokens_new RENAME TO edge_tokens;
    """,
    # 10: domains, their records, the scoped DNS API keys and the exits' transfer keys (edgedns.py)
    """
    CREATE TABLE edge_domains (
        name TEXT PRIMARY KEY,                   -- the zone: example.com, home.example.com, 168.192.in-addr.arpa
        kind TEXT NOT NULL CHECK (kind IN ('external', 'internal')),
        hosting TEXT NOT NULL CHECK (hosting IN ('exits', 'provider', 'manual', 'internal')),
        provider TEXT,                           -- dnsproviders.KINDS, for hosting provider
        options_json TEXT NOT NULL DEFAULT '{}', -- the provider's options: never a secret
        secret_json TEXT,                        -- the provider's secret, sealed to the controller's dns.seal; never shown again
        exits_json TEXT NOT NULL DEFAULT '[]',   -- hosting exits: the exits that are its nameservers, ns1, ns2, ... in this order
        secondary_json TEXT,                     -- an external secondary: {name, address}
        dnssec INTEGER NOT NULL DEFAULT 0,
        ds_json TEXT,                            -- the DS records to give the registrar, once signed
        wildcard INTEGER NOT NULL DEFAULT 0,     -- a wildcard certificate (DNS-01) for its names one label down
        lan_json TEXT,                           -- internal: where its records are pushed on the LAN (lanpush.py), secret sealed
        pushed_json TEXT,                        -- the rrsets as last pushed to where it is hosted: what drift is measured from
        drift_json TEXT,                         -- rrsets changed there by someone else since: never overwritten unasked
        sync_error TEXT,
        synced_at INTEGER,
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        updated_at INTEGER
    );
    CREATE TABLE edge_records (
        zone TEXT NOT NULL REFERENCES edge_domains (name) ON DELETE CASCADE,
        name TEXT NOT NULL,                      -- relative to the zone, '@' for its own name
        type TEXT NOT NULL,
        ttl INTEGER NOT NULL,
        values_json TEXT NOT NULL,
        managed TEXT,                            -- NULL: a person's; resource:<name>, ns, glue:<exit>, acme:<exit>, key:<api key>
        pinned INTEGER NOT NULL DEFAULT 0,       -- a managed record the controller leaves as it is
        updated_at INTEGER NOT NULL,
        updated_by TEXT NOT NULL,
        PRIMARY KEY (zone, name, type)
    );
    CREATE TABLE edge_dns_keys (
        name TEXT PRIMARY KEY,
        key_hash TEXT NOT NULL UNIQUE,           -- SHA-256 of the key, in hex; the key itself is shown once and never kept
        scopes_json TEXT NOT NULL,               -- [{zone, names: [patterns], types: [...]}]
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        last_used INTEGER,
        uses INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE edge_dns_tsig (
        exit TEXT PRIMARY KEY,                   -- an exit that is a nameserver: the key its secondary transfers zones with
        name TEXT NOT NULL,
        secret_json TEXT NOT NULL,               -- sealed to the controller's dns.seal
        exit_json TEXT NOT NULL,                 -- the same secret sealed to the exit's seal key
        exit_seal TEXT NOT NULL,                 -- that seal key's fingerprint: a new one (the exit enrolled again) makes a new secret
        created_at INTEGER NOT NULL
    );
    ALTER TABLE edge_resources ADD COLUMN zone TEXT;   -- a private resource's internal domain: <name>.<zone> beside <name>.edge.internal
    """,
    # 11: several exits per resource, all active (resourceexits.py, exithealth.py). A resource's exits in order, each with its role
    # (active: in DNS while healthy; standby: in DNS only when no active one is; drain: configured, never in DNS) and weight; the
    # exit and standby of before are its first two (the standby "standby only"). edge_exit_health is each exit's health per
    # resource with its hysteresis; edge_probes what the other exits' probes last found; edge_failover the exits a resource's
    # records hold now and why; edge_node_traffic each exit's requests and bytes per hour. relay_port: the port a resource is
    # passed on at, on the edge network, to the exits of remote devices that do not serve it. dns_pinned: its records are left
    # as they are, by plans and health alike.
    """
    CREATE TABLE edge_resource_exits (
        resource TEXT NOT NULL,
        exit TEXT NOT NULL,
        position INTEGER NOT NULL,
        role TEXT NOT NULL DEFAULT 'active' CHECK (role IN ('active', 'standby', 'drain')),
        weight INTEGER NOT NULL DEFAULT 1,
        drained_from TEXT,                       -- the role a drained exit had (exit-drain), given back when it is undrained
        PRIMARY KEY (resource, exit)
    );
    INSERT INTO edge_resource_exits (resource, exit, position, role)
        SELECT name, exit_host, 1, 'active' FROM edge_resources WHERE exit_host IS NOT NULL;
    INSERT INTO edge_resource_exits (resource, exit, position, role)
        SELECT name, standby_host, 2, 'standby' FROM edge_resources
        WHERE standby_host IS NOT NULL AND (exit_host IS NULL OR standby_host != exit_host);
    CREATE TABLE edge_exit_health (
        exit TEXT NOT NULL,
        resource TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('up', 'down')),
        since INTEGER NOT NULL,                  -- when it last changed
        pending TEXT,                            -- what the observations say while it waits out the hysteresis
        pending_since INTEGER,
        why TEXT,
        observed_at INTEGER,
        PRIMARY KEY (exit, resource)
    );
    CREATE TABLE edge_probes (
        prober TEXT NOT NULL,                    -- the exit that probed
        exit TEXT NOT NULL,                      -- the exit probed
        resource TEXT NOT NULL,
        path TEXT NOT NULL CHECK (path IN ('public', 'mesh')),
        ok INTEGER NOT NULL,
        at INTEGER NOT NULL,
        detail TEXT,
        ok_at INTEGER,                           -- the last time this path answered: a public path never seen working is not believed
        PRIMARY KEY (prober, exit, resource, path)
    );
    CREATE TABLE edge_failover (
        resource TEXT PRIMARY KEY,
        exits_json TEXT NOT NULL,                -- the exits whose addresses its records hold
        mode TEXT NOT NULL,                      -- active, standby (every active one down), last (everything down: kept), none
        changed_at INTEGER NOT NULL,
        why TEXT
    );
    CREATE TABLE edge_node_traffic (
        node TEXT NOT NULL,
        hour INTEGER NOT NULL,
        requests INTEGER NOT NULL DEFAULT 0,
        denied INTEGER NOT NULL DEFAULT 0,
        bytes_in INTEGER NOT NULL DEFAULT 0,
        bytes_out INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (node, hour)
    );
    ALTER TABLE edge_resources ADD COLUMN relay_port INTEGER;
    ALTER TABLE edge_resources ADD COLUMN dns_pinned INTEGER NOT NULL DEFAULT 0;
    UPDATE edge_resources SET relay_port = 39000 + (SELECT count(*) FROM edge_resources r2 WHERE r2.name < edge_resources.name);
    CREATE UNIQUE INDEX edge_resources_relay ON edge_resources (relay_port);
    """,
    # 12: workers on the exits (edgeworkers.py, compile_workers.py). A worker and its versions (each the whole definition, its
    # SHA-256 over the canonical JSON); one attachment per HTTP resource: the worker, fail open or closed, the time and memory
    # limits, its Durable Objects' namespace key, their home exit and epoch; the last snapshot of each resource's Durable Objects
    # taken on its home, and the parts of one being sent; the worker's console lines and exceptions, per resource and exit.
    """
    CREATE TABLE edge_workers (
        name TEXT PRIMARY KEY,
        version INTEGER NOT NULL,                -- the current version: what every attachment runs
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        updated_by TEXT NOT NULL
    );
    CREATE TABLE edge_worker_versions (
        worker TEXT NOT NULL,
        version INTEGER NOT NULL,
        sha256 TEXT NOT NULL,                    -- over the canonical JSON of definition_json
        definition_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        plan_id INTEGER,
        PRIMARY KEY (worker, version)
    );
    CREATE TABLE edge_worker_attach (
        resource TEXT PRIMARY KEY,
        worker TEXT NOT NULL,
        fail TEXT NOT NULL DEFAULT 'closed' CHECK (fail IN ('closed', 'open')),
        timeout_ms INTEGER NOT NULL DEFAULT 5000,
        memory_mb INTEGER NOT NULL DEFAULT 128,
        do_key TEXT NOT NULL,                    -- the Durable Object namespaces' uniqueKey prefix: 32 hex digits, kept for good
        home TEXT,                               -- the exit that holds its Durable Objects
        epoch INTEGER NOT NULL DEFAULT 0,        -- one more each time the home moves
        home_since INTEGER,
        attached_at INTEGER NOT NULL,
        attached_by TEXT NOT NULL
    );
    CREATE TABLE edge_worker_state (
        resource TEXT PRIMARY KEY,
        exit TEXT NOT NULL,                      -- the home that took it
        epoch INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        size INTEGER NOT NULL,
        data BLOB NOT NULL,                      -- tar.gz of the namespaces' SQLite files
        taken_at INTEGER NOT NULL
    );
    CREATE TABLE edge_worker_state_parts (
        resource TEXT NOT NULL,
        exit TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        idx INTEGER NOT NULL,
        count INTEGER NOT NULL,
        epoch INTEGER NOT NULL,
        data BLOB NOT NULL,
        at INTEGER NOT NULL,
        PRIMARY KEY (resource, exit, sha256, idx)
    );
    CREATE TABLE edge_worker_logs (
        id INTEGER PRIMARY KEY,
        resource TEXT NOT NULL,
        exit TEXT NOT NULL,
        at INTEGER NOT NULL,
        level TEXT NOT NULL,
        msg TEXT NOT NULL
    );
    CREATE INDEX edge_worker_logs_resource ON edge_worker_logs (resource, id);
    """,
    # 13: encrypted DNS for remote devices (devicedns.py): each device's token, as SHA-256 only (it goes with the device's row when
    # it is revoked), and what the exits count: per device and day, and the names asked only where an exit's log_names is on
    """
    ALTER TABLE edge_devices ADD COLUMN dns_token TEXT;
    ALTER TABLE edge_devices ADD COLUMN dns_token_at INTEGER;
    CREATE TABLE edge_dns_counts (
        exit TEXT NOT NULL,
        device TEXT NOT NULL,                    -- '-' for questions no device's token or address was found for (refused)
        day INTEGER NOT NULL,
        queries INTEGER NOT NULL DEFAULT 0,
        nxdomain INTEGER NOT NULL DEFAULT 0,
        refused INTEGER NOT NULL DEFAULT 0,
        servfail INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (exit, device, day)
    );
    CREATE TABLE edge_dns_names (
        id INTEGER PRIMARY KEY,
        exit TEXT NOT NULL,
        device TEXT NOT NULL,
        at INTEGER NOT NULL,
        name TEXT NOT NULL,
        type TEXT NOT NULL,
        rcode TEXT NOT NULL
    );
    CREATE INDEX edge_dns_names_device ON edge_dns_names (device, id);
    """,
    # 14: encrypted DNS beside a site connector (sitedns.py): the tokens of the outside clients a site answers, as SHA-256 only; and
    # which node, and which kind of node, each DNS count and name is from (an exit's, as before, or a site's)
    """
    CREATE TABLE edge_site_dns_clients (
        id INTEGER PRIMARY KEY,
        site TEXT NOT NULL,
        label TEXT NOT NULL,
        token_sha256 TEXT NOT NULL,
        created INTEGER NOT NULL,
        revoked INTEGER
    );
    CREATE INDEX edge_site_dns_clients_site ON edge_site_dns_clients (site, revoked);
    ALTER TABLE edge_dns_counts ADD COLUMN node TEXT;
    ALTER TABLE edge_dns_counts ADD COLUMN kind TEXT NOT NULL DEFAULT 'exit';
    UPDATE edge_dns_counts SET node = exit;
    ALTER TABLE edge_dns_names ADD COLUMN node TEXT;
    ALTER TABLE edge_dns_names ADD COLUMN kind TEXT NOT NULL DEFAULT 'exit';
    UPDATE edge_dns_names SET node = exit;
    """,
    # 15: what the hidden primary signs a domain with (edgedns.py): 13, as every signed domain before this
    """
    ALTER TABLE edge_domains ADD COLUMN dnssec_algorithm INTEGER NOT NULL DEFAULT 13;
    """,
    # 16: per-resource PIN/password auth (exitpin.py), layered policy rules (master, defaults, exit:<name>, site:<name>),
    # and node routing permissions (edgepolicy.py)
    """
    ALTER TABLE edge_resources ADD COLUMN pin_hash TEXT;
    ALTER TABLE edge_resources ADD COLUMN pin_version TEXT;
    ALTER TABLE edge_resources ADD COLUMN pin_ttl INTEGER NOT NULL DEFAULT 43200;
    ALTER TABLE edge_resources ADD COLUMN pin_label TEXT NOT NULL DEFAULT '';
    CREATE TABLE edge_policy_rules (
        scope TEXT NOT NULL,
        position INTEGER NOT NULL,
        rule_json TEXT NOT NULL,
        PRIMARY KEY (scope, position)
    );
    CREATE TABLE edge_node_permissions (
        node TEXT PRIMARY KEY,
        kind TEXT NOT NULL CHECK (kind IN ('exit', 'site')),
        mode TEXT NOT NULL DEFAULT 'all' CHECK (mode IN ('all', 'allowlist')),
        allowed_sites_json TEXT NOT NULL DEFAULT '[]',
        allowed_resources_json TEXT NOT NULL DEFAULT '[]',
        allowed_exits_json TEXT NOT NULL DEFAULT '[]',
        updated_at INTEGER,
        updated_by TEXT
    );
    """,
    # 17: the exits' update turns (updatelease.py, issue #44): who holds the turn to install a release, and the rollouts halted
    """
    CREATE TABLE edge_update_leases (
        release TEXT NOT NULL,
        node TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('held', 'healthy', 'failed', 'returned', 'expired')),
        granted_at INTEGER NOT NULL,
        until INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (release, node)
    );
    CREATE TABLE edge_update_halts (
        release TEXT PRIMARY KEY,
        node TEXT NOT NULL,
        reason TEXT NOT NULL,
        at INTEGER NOT NULL,
        resumed_at INTEGER,
        resumed_by TEXT
    );
    """,
]


def connect(path) -> sqlite3.Connection:
    """A connection with foreign keys on, WAL, and autocommit: a transaction is opened by `with tx(conn):`."""
    conn = sqlite3.connect(str(path), timeout=10, isolation_level=None, check_same_thread=False)
    conn.execute('PRAGMA foreign_keys = ON')
    conn.execute('PRAGMA journal_mode = WAL')
    conn.execute('PRAGMA busy_timeout = 10000')
    return conn


class tx:
    """BEGIN IMMEDIATE … COMMIT, or ROLLBACK when the block raises. Immediate, so two writers never both read the same head."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def __enter__(self):
        self.conn.execute('BEGIN IMMEDIATE')
        return self.conn

    def __exit__(self, kind, value, tb):
        self.conn.execute('COMMIT' if kind is None else 'ROLLBACK')
        return False


def version(conn: sqlite3.Connection) -> int:
    return conn.execute('PRAGMA user_version').fetchone()[0]


def migrate(conn: sqlite3.Connection) -> int:
    """Applies the migrations this database has not had, each in its own transaction. Returns the version it is at."""
    at = version(conn)
    if at > len(MIGRATIONS):
        raise RuntimeError(f'the edge database is at version {at}, newer than this storageforge-edge ({len(MIGRATIONS)})')
    for number, sql in enumerate(MIGRATIONS[at:], start=at + 1):
        try:
            conn.executescript(f'BEGIN IMMEDIATE;\n{sql}\nPRAGMA user_version = {number};\nCOMMIT;')
        except sqlite3.Error:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
    return version(conn)


def get_setting(conn: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    row = conn.execute('SELECT value FROM edge_settings WHERE key = ?', (key,)).fetchone()
    return row[0] if row else default


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute('INSERT INTO edge_settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value',
                 (key, value))
