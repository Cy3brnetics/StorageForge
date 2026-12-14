-- StorageForge schema v107 · sqlite: lockdown enforce (lockdown.py, steps_lockdown.py). enforced_at: when the host first confirmed
-- enforce, over the storage network (the canary is the earliest; "unlock all" goes in the reverse order); cleared when it is unlocked.
-- events_json: what the controller learned of the host's lockdown since, each the last of its kind: the confirm sequence's outcome
-- (confirm), the exposure check after it (verify), a connection refused for want of the storage network (no_path), the lifeline the
-- host opened by itself (lifeline) and a lockdown taken off at a console (local_off). The alerts read them as findings.
ALTER TABLE lockdown ADD COLUMN enforced_at BIGINT;
ALTER TABLE lockdown ADD COLUMN events_json TEXT NOT NULL DEFAULT '{}';

INSERT INTO schema_version (version, name, applied_at)
VALUES (107, 'lockdown_enforce', CAST(strftime('%s', 'now') AS INTEGER));
