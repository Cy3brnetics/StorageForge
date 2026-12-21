-- StorageForge schema v112 · sqlite: the idle sign-out of the web UI (users.idle_minutes, a setting). last_seen_at: when this browser's
-- session was last used by a person (a page load, or a request the page made after input; background polls do not count). A session
-- unused for longer than the setting is ended: idle_ended_at is set and the row kept, with auth_hash (the SHA-256 of the sign-in
-- service's cookie the session began with), so the same sign-in is refused here until the person signs in again, even when the
-- sign-in service could not be told to end it. Rows go 8 hours after they began, as before.
ALTER TABLE web_sessions ADD COLUMN last_seen_at INTEGER;
ALTER TABLE web_sessions ADD COLUMN auth_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE web_sessions ADD COLUMN idle_ended_at INTEGER;

INSERT INTO schema_version (version, name, applied_at)
VALUES (112, 'web_session_idle', CAST(strftime('%s', 'now') AS INTEGER));
