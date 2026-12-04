-- StorageForge schema v89 · sqlite: which install script a remote node was given, and the end of an SSH key exchange exception
-- left behind. The tunnel's sshd takes post-quantum key exchange only, and a node installed with an older script dials it with
-- whatever its OpenSSH prefers: NULL marks those, so the remote nodes page and the crypto inventory can say to reinstall them
-- (remotes.SCRIPT_VERSION).
ALTER TABLE remote_nodes ADD COLUMN script_version INTEGER;

-- An SSH key exchange exception a retire or a device removal left behind, from before they took it along (pqpolicy.forget_machine),
-- ends now: a later machine of that name must not be reached under an allowance nobody gave it. The row stays, expired, so the
-- exceptions list still says who granted it and why.
UPDATE pq_exceptions SET expires_at = CAST(strftime('%s', 'now') AS INTEGER)
WHERE kind = 'ssh-kex' AND (expires_at IS NULL OR expires_at > CAST(strftime('%s', 'now') AS INTEGER))
  AND ((subject_type = 'host' AND NOT EXISTS (SELECT 1 FROM hosts h WHERE lower(h.hostname) = lower(pq_exceptions.subject)))
    OR (subject_type = 'device' AND NOT EXISTS (SELECT 1 FROM network_devices d WHERE lower(d.name) = lower(pq_exceptions.subject))));

INSERT INTO schema_version (version, name, applied_at)
VALUES (89, 'remote_node_script', CAST(strftime('%s', 'now') AS INTEGER));
