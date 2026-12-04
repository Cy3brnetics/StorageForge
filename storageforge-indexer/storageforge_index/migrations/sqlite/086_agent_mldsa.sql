-- StorageForge schema v86 · sqlite: each agent's ML-DSA-87 key (agent/src/batchsig.rs), pinned beside its identity key, so that every
-- batch it sends is checked with both. mldsa_key: the raw 2592-byte public key in base64, pinned in the same flow as public_key
-- (storageforge-agentctl's enroll, or the first apply after the agent made it). NULL: not pinned yet, and the receiver refuses
-- the agent's batches until it is. mldsa_pending: a key that came back other than the pinned one, kept for an admin to accept;
-- until then batches signed with it are refused. Nothing here is secret.
ALTER TABLE agents ADD COLUMN mldsa_key TEXT;
ALTER TABLE agents ADD COLUMN mldsa_pending TEXT;

INSERT INTO schema_version (version, name, applied_at)
VALUES (86, 'agent_mldsa', CAST(strftime('%s', 'now') AS INTEGER));
