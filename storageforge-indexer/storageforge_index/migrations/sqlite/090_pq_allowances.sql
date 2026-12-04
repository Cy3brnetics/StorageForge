-- StorageForge schema v90 · sqlite: what each artifact installed on a host allows of classical SSH key exchange (pqallow.py).
-- A job conf, an installed task, a move's timers, a share mount, a schedule's script or a restore test's timer carries the mode
-- StorageForge decided for each destination when it wrote it. A prefer with an end carries that end to the host, which checks its own clock; a revoked exception, or the policy
-- going back to strict, reaches the host only when it is planned again. This is the record that shows which ones still allow classical
-- key exchange to a destination that no longer has an allowance. Only an artifact that allows some is recorded.
CREATE TABLE pq_allowances (
    allowance_id  INTEGER PRIMARY KEY,
    kind          TEXT    NOT NULL,                 -- job, task, moves, share, schedule, restore-test
    item          TEXT    NOT NULL,                 -- the job id, the task, the plan, the share's server, the schedule, the test
    host          TEXT    NOT NULL,                 -- where it is installed
    destinations  TEXT    NOT NULL,                 -- JSON: [[type, name, until], ...]: type host, device or address (decided per destination) or name (a word of SF_KEX_PREFER, * for the prefer policy)
    until_at      BIGINT,                           -- the latest end among them; NULL when one has none
    basis         TEXT    NOT NULL,                 -- policy (the prefer policy) or exception
    recorded_at   BIGINT  NOT NULL,
    UNIQUE (kind, item, host)
);

INSERT INTO schema_version (version, name, applied_at)
VALUES (90, 'pq_allowances', CAST(strftime('%s', 'now') AS INTEGER));
