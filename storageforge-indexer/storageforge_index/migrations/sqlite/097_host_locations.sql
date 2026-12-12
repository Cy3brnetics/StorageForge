-- StorageForge schema v97 · sqlite: where each machine stands and a note about it, typed by a person on the Datacenter page (datacenter.py).
-- site > room > rack > rack_u, each optional; note is free text. Keyed by hostname as the design tables are, so it survives a rescan.
-- Nothing here is secret, but it is typed by people and cannot be rebuilt from a scan: backup.ESSENTIAL.
CREATE TABLE host_locations (
    hostname    TEXT    NOT NULL PRIMARY KEY,
    site        TEXT    NOT NULL DEFAULT '',
    room        TEXT    NOT NULL DEFAULT '',
    rack        TEXT    NOT NULL DEFAULT '',
    rack_u      INTEGER,
    note        TEXT    NOT NULL DEFAULT '',
    updated_by  TEXT    NOT NULL DEFAULT '',
    updated_at  BIGINT  NOT NULL DEFAULT 0
);

INSERT INTO schema_version (version, name, applied_at)
VALUES (97, 'host_locations', CAST(strftime('%s', 'now') AS INTEGER));
