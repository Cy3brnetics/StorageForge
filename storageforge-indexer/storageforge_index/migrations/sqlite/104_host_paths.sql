-- StorageForge schema v104 · sqlite: the addresses a host is reached at (hostpaths.py). hosts.ssh_host stays the host's own address, the
-- name its key is pinned under; each row here is another address and port the same machine answers at, tried in order when one is
-- down. verified: a login there proved the pinned host key (a scan that found the same keys, or a test); only those are tried.
-- position: the operator's order, NULL for the default (LAN, Tailscale, other). A row with kind 'sfnet' or for ssh_host itself holds
-- only the state of that path (last ok, last failure, cooling): the storage network address comes from sfnetwork, never from here.
-- Operator rows are typed by people: backup.ESSENTIAL. Nothing here is secret.
-- hosts.require_sfnet: the host is reached over the storage network only, never another path (the lockdown sets it).
CREATE TABLE host_paths (
    path_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id        INTEGER   NOT NULL REFERENCES hosts (host_id) ON DELETE CASCADE,
    address        TEXT    NOT NULL,
    port           INTEGER NOT NULL DEFAULT 22,
    kind           TEXT    NOT NULL DEFAULT 'other',
    label          TEXT    NOT NULL DEFAULT '',
    source         TEXT    NOT NULL DEFAULT 'operator',
    verified       INTEGER NOT NULL DEFAULT 0,
    position       INTEGER,
    added_by       TEXT    NOT NULL DEFAULT '',
    added_at       BIGINT  NOT NULL DEFAULT 0,
    last_ok_at     BIGINT,
    last_fail_at   BIGINT,
    last_fail      TEXT,
    cool_until     BIGINT,
    last_used_at   BIGINT,
    last_used_for  TEXT,
    UNIQUE (host_id, address, port)
);

ALTER TABLE hosts ADD COLUMN require_sfnet INTEGER NOT NULL DEFAULT 0;

INSERT INTO schema_version (version, name, applied_at)
VALUES (104, 'host_paths', CAST(strftime('%s', 'now') AS INTEGER));
