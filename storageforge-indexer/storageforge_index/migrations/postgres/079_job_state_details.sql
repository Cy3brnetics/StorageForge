-- StorageForge schema v79 · postgres: live byte counters, start timestamp and phase detail on job_state.
ALTER TABLE job_state ADD COLUMN bytes BIGINT;
ALTER TABLE job_state ADD COLUMN total_bytes BIGINT;
ALTER TABLE job_state ADD COLUMN started_at BIGINT;
ALTER TABLE job_state ADD COLUMN detail TEXT;

INSERT INTO schema_version (version, name, applied_at)
VALUES (79, 'job_state_details', EXTRACT(EPOCH FROM now())::BIGINT);
