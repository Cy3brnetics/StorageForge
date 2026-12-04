-- StorageForge schema v93 · sqlite: what the check of each of the controller's TLS endpoints negotiated, apart from what a
-- connection reported (tlspeers.py). The check is the openssl command's handshake with the controller's own offer, whose library
-- may differ from the one Python links: tls_group stays the group a real connection named, which the crypto inventory shows as the
-- last connection's, and checked_group is the check's, shown as the check's.
ALTER TABLE tls_peers ADD COLUMN checked_group TEXT;

-- The checks before this one offered the hybrid groups alone, so their answer said what the endpoint can do, not what the
-- controller's connections take, and wrote that group into tls_group. A row whose last word was such a check (it has a note) loses
-- both, and its check time, so the next check (on save or read, or the security loop's) records what the controller's offer gets.
-- What a connection said by its protocol (TLS 1.2 carries no hybrid) stays, and a connection that names its group records it again.
UPDATE tls_peers SET tls_group = NULL, checked_at = NULL,
                     hybrid = CASE WHEN protocol IS NULL OR protocol = 'TLSv1.3' THEN NULL ELSE hybrid END
WHERE note IS NOT NULL;

INSERT INTO schema_version (version, name, applied_at)
VALUES (93, 'tls_checked_group', CAST(strftime('%s', 'now') AS INTEGER));
