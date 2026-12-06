-- StorageForge schema v84 · sqlite: multiple container engines per host and stored container networks
-- A host can run both Docker and rootful Podman; key docker_hosts by (host_id, engine) with '' for
-- compose-only rows (SQLite and PostgreSQL both treat NULLs as distinct in unique indexes, so ''
-- keeps one row per host and engine). Compose files are read once per host and stored on the Docker
-- row when both engines are present (otherwise on the only engine row, or the '' compose-only row)
-- so un-deployed stacks are not shown twice.
CREATE TABLE docker_hosts_new (
    host_id          INTEGER NOT NULL REFERENCES hosts (host_id) ON DELETE CASCADE,
    engine           TEXT NOT NULL DEFAULT '',
    access           TEXT,
    root_dir         TEXT,
    containers_json  TEXT NOT NULL DEFAULT '[]',
    volumes_json     TEXT NOT NULL DEFAULT '[]',
    compose_json     TEXT NOT NULL DEFAULT '[]',
    networks_json    TEXT NOT NULL DEFAULT '[]',
    error            TEXT,
    scan_id          BIGINT,
    updated_at       BIGINT,
    settings_json    TEXT,
    PRIMARY KEY (host_id, engine)
);

INSERT INTO docker_hosts_new (
    host_id, engine, access, root_dir, containers_json, volumes_json, compose_json,
    networks_json, error, scan_id, updated_at, settings_json
)
SELECT
    host_id, COALESCE(engine, ''), access, root_dir, containers_json, volumes_json, compose_json,
    '[]', error, scan_id, updated_at, settings_json
FROM docker_hosts;

DROP TABLE docker_hosts;
ALTER TABLE docker_hosts_new RENAME TO docker_hosts;

INSERT INTO schema_version (version, name, applied_at)
VALUES (84, 'docker_engines', CAST(strftime('%s', 'now') AS INTEGER));
