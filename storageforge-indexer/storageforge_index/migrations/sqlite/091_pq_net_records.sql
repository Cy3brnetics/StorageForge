-- StorageForge schema v91 · sqlite: two records the post-quantum fix round keeps.
--
-- secret_installs: a WireGuard preshared key a host has proved it took. secret_deliveries says a secret was released to a host,
-- which happens before any step runs; this says the step that uses it then succeeded, from the line the wg-peer step prints once
-- wg set has the key (sfnetwork.py). Only names, hosts and when: never a key.
CREATE TABLE secret_installs (
    name         TEXT    NOT NULL,
    host         TEXT    NOT NULL,
    step         TEXT    NOT NULL,
    installed_at INTEGER NOT NULL,
    PRIMARY KEY (name, host, step)
);

-- tls_peers: the controller's own TLS clients (API connections, alert webhooks, the self-update check), and what each endpoint
-- negotiated or offers (tlspeers.py). The controller offers hybrid post-quantum groups first and takes classical where the other
-- end has nothing else: this makes each such endpoint visible in the crypto inventory instead of silent.
CREATE TABLE tls_peers (
    peer       TEXT    PRIMARY KEY,         -- api:<conn_id>, webhook:<host:port> or selfupdate
    what       TEXT    NOT NULL,            -- api-connection, webhook or self-update
    label      TEXT    NOT NULL,
    address    TEXT    NOT NULL,            -- host:port
    protocol   TEXT,                        -- what the last connection negotiated: TLSv1.3, TLSv1.2
    tls_group  TEXT,                        -- its key exchange group, where the Python names it
    hybrid     INTEGER,                     -- 1: takes a hybrid group, 0: does not, NULL: not checked
    seen_at    INTEGER,
    checked_at INTEGER,
    note       TEXT                         -- why it was not checked, or what the check met
);

INSERT INTO schema_version (version, name, applied_at)
VALUES (91, 'pq_net_records', CAST(strftime('%s', 'now') AS INTEGER));
