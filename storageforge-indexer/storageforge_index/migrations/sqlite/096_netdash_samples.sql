-- StorageForge schema v96 · sqlite: the network dashboard's history. One row every five minutes or so, written after the device reads:
-- how many devices answered, how many clients they saw, and per device whether it answered, its CPU and its client count, so the
-- dashboard can draw clients over time, work out availability over 30 days and compare each device with its own usual hour of day.
-- data_json: {"devices", "online", "clients", "wireless", "hosts", "hosts_ok", "per": {device: [online 0/1, cpu or null, clients]}}.
-- Kept 30 days (netdash.KEEP_SECS). Nothing here is secret.
CREATE TABLE netdash_samples (
    at         BIGINT  NOT NULL PRIMARY KEY,
    data_json  TEXT    NOT NULL DEFAULT '{}'
);

INSERT INTO schema_version (version, name, applied_at)
VALUES (96, 'netdash_samples', CAST(strftime('%s', 'now') AS INTEGER));
