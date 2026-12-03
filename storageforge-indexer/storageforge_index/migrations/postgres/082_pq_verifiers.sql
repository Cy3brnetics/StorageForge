-- StorageForge schema v82 · postgres: post-quantum signatures (pqsign.py).
-- ssh_keys takes ML-DSA-87 keys (key_type mldsa87): the twins of the Ed25519 signing keys, their 32-byte seed sealed as any key's
-- private half is. The CHECK on key_type is replaced, whatever name it was given.
-- pq_verifiers: which ML-DSA-87 key each host's signature verifier pinned. kind is deploy (storageforge-run) or agent
-- (storageforge-agentctl). mode is required or preferred, with the SHA-256 of the raw public key; NULL for both when the host pinned
-- Ed25519 alone, and a host with no row was set up before: both get Ed25519 signatures alone and the crypto inventory lists them to
-- be set up again. mldsa_capable: whether the host's openssl verified ML-DSA-87 at setup.
DO $$
DECLARE c TEXT;
BEGIN
    FOR c IN SELECT conname FROM pg_constraint WHERE conrelid = 'ssh_keys'::regclass AND contype = 'c'
                                                 AND pg_get_constraintdef(oid) LIKE '%key_type%' LOOP
        EXECUTE format('ALTER TABLE ssh_keys DROP CONSTRAINT %I', c);
    END LOOP;
END $$;
ALTER TABLE ssh_keys ADD CONSTRAINT ssh_keys_key_type_check CHECK (key_type IN ('ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256',
                                                                              'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'mldsa87'));

CREATE TABLE pq_verifiers (
    kind           TEXT NOT NULL,
    host           TEXT NOT NULL,
    runner_version INTEGER,
    mode           TEXT,
    mldsa_sha256   TEXT,
    mldsa_capable  INTEGER,
    updated_at     BIGINT NOT NULL,
    updated_by     TEXT,
    PRIMARY KEY (kind, host)
);

INSERT INTO schema_version (version, name, applied_at)
VALUES (82, 'pq_verifiers', EXTRACT(EPOCH FROM now())::BIGINT);
