-- StorageForge schema v84 · postgres: multiple container engines per host and stored container networks
-- A host can run both Docker and rootful Podman; key docker_hosts by (host_id, engine) with '' for
-- compose-only rows (PostgreSQL treats NULLs as distinct in unique indexes and forbids NULL in a
-- PRIMARY KEY, so '' keeps one row per host and engine). Compose files are read once per host and
-- stored on the Docker row when both engines are present (otherwise on the only engine row, or the
-- '' compose-only row) so un-deployed stacks are not shown twice.
UPDATE docker_hosts SET engine = '' WHERE engine IS NULL;
ALTER TABLE docker_hosts ALTER COLUMN engine SET DEFAULT '';
ALTER TABLE docker_hosts ALTER COLUMN engine SET NOT NULL;
ALTER TABLE docker_hosts DROP CONSTRAINT docker_hosts_pkey;
ALTER TABLE docker_hosts ADD PRIMARY KEY (host_id, engine);
ALTER TABLE docker_hosts ADD COLUMN networks_json TEXT NOT NULL DEFAULT '[]';

INSERT INTO schema_version (version, name, applied_at)
VALUES (84, 'docker_engines', extract(epoch FROM now())::bigint);
