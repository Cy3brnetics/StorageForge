-- StorageForge schema v88 · sqlite: the ML-DSA-87 half of signed scan payloads (scansign.py). A host whose openssl is 3.5 or later
-- signs each payload with its scan-sign Ed25519 key and its scan-sign-mldsa87 key together; the raw public half of the second
-- (base64, 2592 bytes) is pinned here beside the first, by the scan access setup or, trust on first use, by the first hybrid
-- signature whose Ed25519 half the pinned key made. Once pinned it is required: only forgetting the host's signing key (an admin
-- action) drops it. mldsa_note says how it was pinned, or why a host has none (what its setup or its last scan said: an openssl
-- older than 3.5, no key yet).
-- Nothing here is secret.
ALTER TABLE scan_signers ADD COLUMN mldsa_public TEXT;
ALTER TABLE scan_signers ADD COLUMN mldsa_pinned_at INTEGER;
ALTER TABLE scan_signers ADD COLUMN mldsa_note TEXT;

INSERT INTO schema_version (version, name, applied_at) VALUES (88, 'scan_mldsa', CAST(strftime('%s','now') AS INTEGER));
