-- StorageForge schema v89 · sqlite: which install script a remote node was given. The tunnel's sshd takes post-quantum key
-- exchange only, and a node installed with an older script dials it with whatever its OpenSSH prefers: NULL marks those, so the
-- remote nodes page and the crypto inventory can say to reinstall them (remotes.SCRIPT_VERSION).
ALTER TABLE remote_nodes ADD COLUMN script_version INTEGER;

INSERT INTO schema_version (version, name, applied_at)
VALUES (89, 'remote_node_script', CAST(strftime('%s', 'now') AS INTEGER));
