-- StorageForge schema v82 · sqlite: post-quantum signatures (pqsign.py).
-- ssh_keys takes ML-DSA-87 keys (key_type mldsa87): the twins of the Ed25519 signing keys, their 32-byte seed sealed as any key's
-- private half is. SQLite cannot change a CHECK in place, so the table is made again with every row, foreign keys off meanwhile
-- (key_bindings points at it, and a drop with them on would take its rows along).
-- pq_verifiers: which ML-DSA-87 key each host's signature verifier pinned. kind is deploy (storageforge-run) or agent
-- (storageforge-agentctl). mode is required or preferred, with the SHA-256 of the raw public key; NULL for both when the host pinned
-- Ed25519 alone, and a host with no row was set up before: both get Ed25519 signatures alone and the crypto inventory lists them to
-- be set up again. mldsa_capable: whether the host's openssl verified ML-DSA-87 at setup.
PRAGMA foreign_keys = OFF;
BEGIN IMMEDIATE;
CREATE TABLE ssh_keys_new (
    key_id       INTEGER PRIMARY KEY,
    key_uuid     TEXT    NOT NULL UNIQUE,
    name         TEXT    NOT NULL UNIQUE,
    key_type     TEXT    NOT NULL CHECK (key_type IN ('ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256',
                                                      'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'mldsa87')),
    public_key   TEXT    NOT NULL,
    fingerprint  TEXT    NOT NULL UNIQUE,                -- SHA256:… as printed by ssh-keygen -lf (of the raw key for mldsa87)
    comment      TEXT,
    dek_nonce    BLOB    NOT NULL,
    wrapped_dek  BLOB    NOT NULL,                       -- 32-byte DEK + 16-byte GCM tag
    key_nonce    BLOB    NOT NULL,
    ciphertext   BLOB    NOT NULL,                       -- OpenSSH private key (the seed for mldsa87) + GCM tag
    created_at   INTEGER NOT NULL,
    rotated_at   INTEGER,
    disabled_at  INTEGER,
    origin       TEXT    NOT NULL DEFAULT 'unknown'
);
INSERT INTO ssh_keys_new (key_id, key_uuid, name, key_type, public_key, fingerprint, comment, dek_nonce, wrapped_dek, key_nonce,
                          ciphertext, created_at, rotated_at, disabled_at, origin)
SELECT key_id, key_uuid, name, key_type, public_key, fingerprint, comment, dek_nonce, wrapped_dek, key_nonce,
       ciphertext, created_at, rotated_at, disabled_at, origin FROM ssh_keys;
DROP TABLE ssh_keys;
ALTER TABLE ssh_keys_new RENAME TO ssh_keys;

CREATE TABLE pq_verifiers (
    kind           TEXT NOT NULL,
    host           TEXT NOT NULL,
    runner_version INTEGER,
    mode           TEXT,
    mldsa_sha256   TEXT,
    mldsa_capable  INTEGER,
    updated_at     INTEGER NOT NULL,
    updated_by     TEXT,
    PRIMARY KEY (kind, host)
);

INSERT INTO schema_version (version, name, applied_at)
VALUES (82, 'pq_verifiers', CAST(strftime('%s', 'now') AS INTEGER));
COMMIT;
PRAGMA foreign_keys = ON;
