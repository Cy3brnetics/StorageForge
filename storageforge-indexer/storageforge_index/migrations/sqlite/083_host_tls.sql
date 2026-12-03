-- StorageForge schema v83 · sqlite: the TLS key exchange each host's last report came to the proxy with (pqtls.py). A host
-- whose curl has OpenSSL older than 3.5 has no hybrid post-quantum group and reports with X25519 alone: the inventory lists those.
-- Nothing here is secret: a group name, a protocol and when.
CREATE TABLE host_tls (
    host         TEXT    PRIMARY KEY,
    tls_group    TEXT,
    tls_protocol TEXT,
    kind         TEXT    NOT NULL,          -- post-quantum, classical or unknown (a name StorageForge does not know)
    endpoint     TEXT    NOT NULL,          -- which report: jobs, scheduler or security
    seen_at      INTEGER NOT NULL
);

INSERT INTO schema_version (version, name, applied_at)
VALUES (83, 'host_tls', CAST(strftime('%s', 'now') AS INTEGER));
