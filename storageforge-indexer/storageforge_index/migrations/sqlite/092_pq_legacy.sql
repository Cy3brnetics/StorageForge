-- StorageForge schema v92 · sqlite: what host-run scripts allow of classical SSH key exchange, recorded truthfully (pqallow.py).
--
-- pq_allowances.handed_out_at: a record a script StorageForge handed out (a download, a CLI print, a schedule's install script, a
-- move plan's script) widened, when it did. Such a script may have been installed by hand, which StorageForge cannot see, so it only
-- ever adds to a record; an install StorageForge performs and sees succeed replaces the record, and clears this.
ALTER TABLE pq_allowances ADD COLUMN handed_out_at BIGINT;

-- pq_legacy: what StorageForge installed on a host before the SSH key exchange policy (schema v90). Those scripts pass no
-- KexAlgorithms, so their ssh uses OpenSSH's default key exchange, classical included, until each is planned again. Each marker
-- goes when StorageForge next installs that artifact there and sees it succeed (deploy.mark_deployed; any plan or receive setup
-- that writes storageforge-job takes a host's job markers; a change plan's goes with its restore tests, by name), when it is taken
-- off, or when an admin acknowledges it.
CREATE TABLE pq_legacy (
    legacy_id     INTEGER PRIMARY KEY,
    kind          TEXT    NOT NULL,                 -- jobs, sends, tasks, shares, schedules, changes (as deployed names them), or moves
    item          TEXT    NOT NULL,                 -- deployed's ref, or the move plan's id
    host          TEXT    NOT NULL,                 -- where it is installed; '' for a move plan until pqallow.legacy_pin gives it one row per host its timers are on
    detail        TEXT    NOT NULL DEFAULT '{}',   -- deployed's detail_json: the name it was installed under
    installed_at  BIGINT  NOT NULL,
    UNIQUE (kind, item, host)
);

-- Only what was installed before the policy: on an upgrade from v0.6.11, v90 is applied in the same run, so everything installed
-- counts; on a database that had v90 already, only what was deployed before it. Every deployed artifact whose script may run ssh on
-- its host: a job plan's (storageforge-job), a send's, a task's, a share's, a schedule's; a change plan's only when it holds a
-- restore test; every move plan, whose script the owner runs by hand. pqallow.legacy_pin then settles, once, from the plans as
-- they are, where each applies: a change plan's keeps the scheduled restore tests over SSH it holds, a move plan's goes to each host
-- its steps install timers on that reach another host, a share's to each client that mounts it.
INSERT INTO pq_legacy (kind, item, host, detail, installed_at)
SELECT kind, ref, host, detail_json, deployed_at FROM deployed
 WHERE kind IN ('jobs', 'sends', 'tasks', 'shares', 'schedules')
   AND deployed_at < (SELECT applied_at FROM schema_version WHERE version = 90);

INSERT INTO pq_legacy (kind, item, host, detail, installed_at)
SELECT d.kind, d.ref, d.host, d.detail_json, d.deployed_at FROM deployed d JOIN change_plans p ON CAST(p.plan_id AS TEXT) = d.ref
 WHERE d.kind = 'changes' AND p.body_json LIKE '%restore-test%'
   AND d.deployed_at < (SELECT applied_at FROM schema_version WHERE version = 90);

INSERT INTO pq_legacy (kind, item, host, detail, installed_at)
SELECT 'moves', CAST(plan_id AS TEXT), '', '{}', created_at FROM move_plans
 WHERE created_at < (SELECT applied_at FROM schema_version WHERE version = 90);

INSERT INTO schema_version (version, name, applied_at)
VALUES (92, 'pq_legacy', CAST(strftime('%s', 'now') AS INTEGER));
