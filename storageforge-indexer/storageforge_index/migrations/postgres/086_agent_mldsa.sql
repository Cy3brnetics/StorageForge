-- StorageForge schema v86 · postgres: each agent's ML-DSA-87 key (agent/src/batchsig.rs), pinned beside its identity key, so that every
-- batch it sends is checked with both. mldsa_key: the raw 2592-byte public key in base64, pinned in the same flow as public_key
-- (storageforge-agentctl's enroll, or the first apply after the agent made it). NULL: not pinned yet, and the receiver refuses
-- the agent's batches until it is. mldsa_pending: a key that came back other than the pinned one, kept for an admin to accept;
-- until then batches signed with it are refused. Nothing here is secret.
ALTER TABLE agents ADD COLUMN mldsa_key TEXT;
ALTER TABLE agents ADD COLUMN mldsa_pending TEXT;
-- The receiver reads mldsa_key, and on PostgreSQL it runs as its own role that may read only the columns of agents it was granted
-- (agentreceiver grant ROLE). A role given those grants before this column existed would be refused on the receiver's first read and
-- the receiver would not start, so every role that may read public_key is given mldsa_key too, here, as the upgrade happens.
-- PUBLIC (grantee 0) is left alone: nothing grants it columns of agents.
DO $$
DECLARE g OID;
BEGIN
    FOR g IN SELECT DISTINCT a.grantee FROM pg_attribute att, aclexplode(att.attacl) a
             WHERE att.attrelid = 'agents'::regclass AND att.attname = 'public_key' AND a.privilege_type = 'SELECT'
                   AND a.grantee <> 0 LOOP
        EXECUTE format('GRANT SELECT (mldsa_key) ON agents TO %s', g::regrole);
    END LOOP;
END $$;

INSERT INTO schema_version (version, name, applied_at)
VALUES (86, 'agent_mldsa', EXTRACT(EPOCH FROM now())::BIGINT);
